// fail2ban-rust — an original, clean-room reimplementation of the core
// SSH-jail idea of Fail2ban (upstream 1.1.1, GPL-2.0-or-later).
// No upstream code was copied. This tool only *analyses* logs and prints a
// dry-run ban plan (text / JSON / nftables / iptables commands for manual
// review). It never executes firewall commands and never needs sudo.
//
// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;

const VERSION: &str = "0.1.0";
const MAX_LINE: usize = 8192;
const MAX_EVENTS: usize = 1_000_000;

#[derive(Clone, Debug)]
struct Config {
    maxretry: u64,
    findtime: i64, // seconds
    bantime: i64,  // seconds
    allow: Vec<Cidr>,
    year: i64, // for syslog timestamps without a year
    format: String, // text | json | nftables | iptables | plan
    lang: String,   // en | ar
    recidive_windows: u64, // windows needed to escalate (default 2)
}

impl Default for Config {
    fn default() -> Self {
        Config {
            maxretry: 5,
            findtime: 600,
            bantime: 3600,
            allow: vec![
                parse_cidr("127.0.0.0/8").unwrap(),
                parse_cidr("::1/128").unwrap(),
            ],
            year: current_year(),
            format: "text".into(),
            lang: "en".into(),
            recidive_windows: 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Cidr {
    addr: IpAddr,
    prefix: u32,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    // IPv4-mapped / compatible IPv6 must not bypass an IPv4 allowlist.
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return IpAddr::V4(v4);
        }
        let seg = v6.segments();
        if seg[..6] == [0, 0, 0, 0, 0, 0] && !(seg[6] == 0 && seg[7] <= 1) {
            return IpAddr::V4(Ipv4Addr::new(
                (seg[6] >> 8) as u8,
                seg[6] as u8,
                (seg[7] >> 8) as u8,
                seg[7] as u8,
            ));
        }
    }
    ip
}

/// Strict IP parse: rejects leading-zero IPv4 (octal ambiguity), hex, etc.
fn parse_ip_strict(s: &str) -> Option<IpAddr> {
    if s.is_empty() || s.len() > 45 {
        return None;
    }
    if s.contains(':') {
        // Reject zone ids and embedded oddities; std parser is strict.
        if s.contains('%') {
            return None;
        }
        let v6: Ipv6Addr = s.parse().ok()?;
        return Some(normalize_ip(IpAddr::V6(v6)));
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut oct = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None; // leading zero: 010.0.0.1 is not 10.0.0.1 here
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        oct[i] = v as u8;
    }
    Some(IpAddr::V4(Ipv4Addr::from(oct)))
}

fn parse_cidr(s: &str) -> Option<Cidr> {
    let s = s.trim();
    if let Some((a, p)) = s.split_once('/') {
        let addr = parse_ip_strict(a)?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u32 = p.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some(Cidr { addr, prefix })
    } else {
        let addr = parse_ip_strict(s)?;
        let prefix = if addr.is_ipv4() { 32 } else { 128 };
        Some(Cidr { addr, prefix })
    }
}

fn cidr_contains(c: &Cidr, ip: IpAddr) -> bool {
    let ip = normalize_ip(ip);
    match (c.addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if c.prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - c.prefix);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if c.prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - c.prefix);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

// ---------- time ----------
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s)
}
fn current_year() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // civil-from-days (Howard Hinnant's algorithm, rederived)
    let z = secs.div_euclid(86400) + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 { y + 1 } else { y }
}
fn month_num(s: &str) -> Option<i64> {
    Some(match s {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6,
        "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    })
}
fn two_digits(s: &str) -> Option<i64> {
    if s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}
/// Parse a leading timestamp; returns (epoch_seconds_utc, rest_of_line).
/// ISO offsets are honoured; syslog times are treated as UTC (documented).
fn parse_timestamp<'a>(line: &'a str, year: i64) -> Option<(i64, &'a str)> {
    let b = line.as_bytes();
    // ISO: YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|±HH:MM]
    if b.len() > 19
        && b[4] == b'-' && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':' && b[16] == b':'
    {
        let y: i64 = line.get(0..4)?.parse().ok()?;
        let mo: i64 = line.get(5..7)?.parse().ok()?;
        let d: i64 = line.get(8..10)?.parse().ok()?;
        let h = two_digits(line.get(11..13)?)?;
        let mi = two_digits(line.get(14..16)?)?;
        let s = two_digits(line.get(17..19)?)?;
        let mut idx = 19;
        if b.get(idx) == Some(&b'.') {
            idx += 1;
            while b.get(idx).map_or(false, |c| c.is_ascii_digit()) {
                idx += 1;
            }
        }
        let mut offset: i64 = 0;
        match b.get(idx) {
            Some(b'Z') => idx += 1,
            Some(b'+') | Some(b'-') => {
                let sign = if b[idx] == b'-' { -1 } else { 1 };
                let oh = two_digits(line.get(idx + 1..idx + 3)?)?;
                let om = if b.get(idx + 3) == Some(&b':') {
                    two_digits(line.get(idx + 4..idx + 6)?)?
                } else {
                    two_digits(line.get(idx + 3..idx + 5)?)?
                };
                offset = sign * (oh * 3600 + om * 60);
                idx += if b.get(idx + 3) == Some(&b':') { 6 } else { 5 };
            }
            _ => {}
        }
        let rest = line.get(idx..)?.trim_start();
        return Some((epoch(y, mo, d, h, mi, s)? - offset, rest));
    }
    // Syslog: "Dec 29 10:00:01" or "Dec  9 10:00:01"
    if b.len() > 15 && b[3] == b' ' {
        let mo = month_num(line.get(0..3)?)?;
        let day_str = line.get(4..6)?.trim();
        let d: i64 = day_str.parse().ok()?;
        if b[6] != b' ' || b[9] != b':' || b[12] != b':' {
            return None;
        }
        let h = two_digits(line.get(7..9)?)?;
        let mi = two_digits(line.get(10..12)?)?;
        let s = two_digits(line.get(13..15)?)?;
        let rest = line.get(15..)?.trim_start();
        return Some((epoch(year, mo, d, h, mi, s)?, rest));
    }
    None
}

// ---------- events ----------
#[derive(Clone, Debug)]
struct Event {
    ts: i64,
    ip: IpAddr,
    user: String,
    kind: &'static str, // failed_password | invalid_user | disconnect | max_auth | failed_publickey
    invalid: bool,
}

fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// Extract the message after a genuine sshd marker. This is the anti-injection
/// anchor: a forged line without `sshd[pid]:` / `sshd:` after the timestamp
/// (e.g. attacker text echoed by another service) is ignored, and the IP is
/// only ever taken from its syntactic slot, never from the username field.
fn sshd_message(rest: &str) -> Option<&str> {
    // rest = "host sshd[123]: msg" | "host sshd-session[123]: msg" |
    //        "host sshd: msg" | "sshd[123]: msg"
    // The marker must directly follow a single hostname token: a marker
    // buried inside another service's message (log injection) is rejected.
    for marker in [" sshd-session[", " sshd[", " sshd-session: ", " sshd: "] {
        if let Some(pos) = rest.find(marker) {
            let host = &rest[..pos];
            if host.is_empty() || host.contains(char::is_whitespace) {
                return None;
            }
            let after = &rest[pos + marker.len()..];
            if marker.ends_with('[') {
                let close = after.find("]: ")?;
                let pid = &after[..close];
                if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                return Some(&after[close + 3..]);
            }
            return Some(after);
        }
    }
    for marker in ["sshd-session[", "sshd["] {
        if let Some(after) = rest.strip_prefix(marker) {
            let close = after.find("]: ")?;
            let pid = &after[..close];
            if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            return Some(&after[close + 3..]);
        }
    }
    if let Some(m) = rest.strip_prefix("sshd: ") {
        return Some(m);
    }
    rest.strip_prefix("sshd-session: ")
}

/// "… from <IP> port <n> …" — IP in its exact slot, followed by a port.
fn ip_after_from_port(tokens: &[&str], from_idx: usize) -> Option<IpAddr> {
    if tokens.get(from_idx) != Some(&"from") {
        return None;
    }
    let ip = parse_ip_strict(tokens.get(from_idx + 1)?)?;
    if tokens.get(from_idx + 2) != Some(&"port") {
        return None;
    }
    let port = tokens.get(from_idx + 3)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(ip)
}

fn parse_event(line: &str, year: i64) -> Option<Event> {
    if line.len() > MAX_LINE || line.bytes().any(|b| b < 0x09 || (0x0e..0x20).contains(&b) || b == 0x7f) {
        return None; // control-char / ANSI injection: drop the line
    }
    let (ts, rest) = parse_timestamp(line.trim_end(), year)?;
    let msg = sshd_message(rest)?;
    let t: Vec<&str> = msg.split_whitespace().collect();
    if t.len() < 4 {
        return None;
    }
    let mk = |ip, user: &str, kind, invalid| -> Option<Event> {
        if valid_user(user) {
            Some(Event { ts, ip, user: user.to_string(), kind, invalid })
        } else {
            None
        }
    };
    match t[0] {
        "Failed" if t.len() >= 7 && (t[1] == "password" || t[1] == "publickey") && t[2] == "for" => {
            let kind = if t[1] == "password" { "failed_password" } else { "failed_publickey" };
            if t[3] == "invalid" && t[4] == "user" {
                mk(ip_after_from_port(&t, 6)?, t[5], kind, true)
            } else {
                mk(ip_after_from_port(&t, 4)?, t[3], kind, false)
            }
        }
        "Invalid" if t.len() >= 7 && t[1] == "user" => {
            // Invalid user <name> from <IP> port <n>
            // Also: Invalid user <name> from <IP>  (no port, older sshd)
            if let Some(ip) = ip_after_from_port(&t, 3) {
                mk(ip, t[2], "invalid_user", true)
            } else if t[3] == "from" && t.len() == 5 {
                mk(parse_ip_strict(t[4])?, t[2], "invalid_user", true)
            } else {
                None
            }
        }
        "Disconnected" | "Connection" => {
            // Disconnected from invalid user <name> <IP> port <n> [preauth]
            // Disconnected from user <name> <IP> port <n>
            // Connection closed by invalid user <name> <IP> port <n> [preauth]
            // Connection closed by <IP> port <n> [preauth]
            // Connection reset by <IP> port <n> [preauth]
            let base = if t[0] == "Disconnected" {
                if t[1] != "from" { return None; }
                2
            } else {
                if !(t[1] == "closed" || t[1] == "reset") || t[2] != "by" { return None; }
                3
            };
            if t.get(base) == Some(&"invalid") && t.get(base + 1) == Some(&"user") {
                let user = t.get(base + 2)?;
                let ip = parse_ip_strict(t.get(base + 3)?)?;
                if t.get(base + 4) != Some(&"port") { return None; }
                mk(ip, user, "disconnect", true)
            } else if t.get(base) == Some(&"user") {
                let user = t.get(base + 1)?;
                let ip = parse_ip_strict(t.get(base + 2)?)?;
                if t.get(base + 3) != Some(&"port") { return None; }
                mk(ip, user, "disconnect", false)
            } else if t[0] == "Connection" {
                let ip = parse_ip_strict(t.get(base)?)?;
                if t.get(base + 1) != Some(&"port") { return None; }
                mk(ip, "-", "disconnect", false)
            } else if t.get(base) == Some(&"authenticating") {
                None // "Disconnected from authenticating user …" — not a failure count
            } else {
                None
            }
        }
        "error:" if msg.starts_with("error: maximum authentication attempts exceeded for ") => {
            // error: maximum authentication attempts exceeded for [invalid user] <name> from <IP> port <n> ssh2 [preauth]
            if t.get(6) == Some(&"invalid") && t.get(7) == Some(&"user") {
                mk(ip_after_from_port(&t, 9)?, t[8], "max_auth", true)
            } else {
                mk(ip_after_from_port(&t, 7)?, t[6], "max_auth", false)
            }
        }
        _ => None,
    }
}

// ---------- analysis ----------
#[derive(Debug)]
struct Verdict {
    ip: IpAddr,
    total: u64,
    window_max: u64,
    users: BTreeSet<String>,
    kinds: BTreeSet<String>,
    invalid: u64,
    first: i64,
    last: i64,
    recidive: u64,
    score: u64,
    reasons: Vec<String>,
    ban: bool,
    bantime: i64,
    allowlisted: bool,
}

fn analyse(events: &[Event], cfg: &Config) -> Vec<Verdict> {
    let mut by_ip: BTreeMap<String, (IpAddr, Vec<&Event>)> = BTreeMap::new();
    for e in events {
        by_ip.entry(e.ip.to_string()).or_insert_with(|| (e.ip, Vec::new())).1.push(e);
    }
    let ar = cfg.lang == "ar";
    let mut out = Vec::new();
    for (_k, (ip, mut evs)) in by_ip {
        evs.sort_by_key(|e| e.ts);
        let total = evs.len() as u64;
        // sliding-window maximum (window = findtime seconds, inclusive)
        let mut window_max = 0u64;
        let mut left = 0usize;
        for right in 0..evs.len() {
            while evs[right].ts - evs[left].ts > cfg.findtime {
                left += 1;
            }
            window_max = window_max.max((right - left + 1) as u64);
        }
        // recidive: greedy non-overlapping windows that each hit maxretry
        let mut recidive = 0u64;
        let mut i = 0usize;
        while i < evs.len() {
            let mut j = i;
            while j < evs.len() && evs[j].ts - evs[i].ts <= cfg.findtime {
                j += 1;
            }
            if (j - i) as u64 >= cfg.maxretry {
                recidive += 1;
                i = j;
            } else {
                i += 1;
            }
        }
        let users: BTreeSet<String> = evs.iter().map(|e| e.user.clone()).collect();
        let kinds: BTreeSet<String> = evs.iter().map(|e| e.kind.to_string()).collect();
        let invalid = evs.iter().filter(|e| e.invalid).count() as u64;
        let allowlisted = cfg.allow.iter().any(|c| cidr_contains(c, ip));
        let ban = !allowlisted && window_max >= cfg.maxretry;
        let escalated = recidive >= cfg.recidive_windows && recidive > 1;
        let bantime = if escalated {
            cfg.bantime.saturating_mul(recidive as i64)
        } else {
            cfg.bantime
        };
        // explained severity score 0..=100
        let mut score: i64 = 0;
        let mut reasons = Vec::new();
        let ratio = if cfg.maxretry > 0 { window_max * 100 / cfg.maxretry } else { 0 };
        let base = ((ratio.min(200) * 40) / 200) as i64; // up to 40
        score += base;
        reasons.push(if ar {
            format!("{} محاولة في نافذة {} ثانية (العتبة {}) (+{})", window_max, cfg.findtime, cfg.maxretry, base)
        } else {
            format!("{} failures in a {}s window (threshold {}) (+{})", window_max, cfg.findtime, cfg.maxretry, base)
        });
        if users.len() > 1 {
            let pts = ((users.len() as i64 - 1) * 5).min(20);
            score += pts;
            reasons.push(if ar {
                format!("{} أسماء مستخدمين مختلفة (+{})", users.len(), pts)
            } else {
                format!("{} distinct usernames (+{})", users.len(), pts)
            });
        }
        if total > 0 && invalid * 2 >= total {
            score += 15;
            reasons.push(if ar {
                format!("أغلب المحاولات لمستخدمين غير موجودين {}/{} (+15)", invalid, total)
            } else {
                format!("mostly invalid users {}/{} (+15)", invalid, total)
            });
        }
        if recidive > 1 {
            let pts = ((recidive as i64 - 1) * 10).min(25);
            score += pts;
            reasons.push(if ar {
                format!("عودة في {} نوافذ منفصلة (recidive) (+{})", recidive, pts)
            } else {
                format!("recidive across {} separate windows (+{})", recidive, pts)
            });
        }
        if allowlisted {
            reasons.push(if ar { "في قائمة السماح — لا حظر".into() } else { "allowlisted — never banned".into() });
        }
        out.push(Verdict {
            ip,
            total,
            window_max,
            users,
            kinds,
            invalid,
            first: evs.first().map(|e| e.ts).unwrap_or(0),
            last: evs.last().map(|e| e.ts).unwrap_or(0),
            recidive,
            score: score.clamp(0, 100) as u64,
            reasons,
            ban,
            bantime,
            allowlisted,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.ip.to_string().cmp(&b.ip.to_string())));
    out
}

// ---------- output ----------
fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn render(verdicts: &[Verdict], cfg: &Config, parsed: u64, ignored: u64) -> String {
    let bans: Vec<&Verdict> = verdicts.iter().filter(|v| v.ban).collect();
    match cfg.format.as_str() {
        "json" => {
            let mut s = String::new();
            s.push_str("{\n");
            s.push_str(&format!(
                "  \"tool\": \"fail2ban-rust\", \"version\": \"{}\", \"mode\": \"dry-run\",\n",
                VERSION
            ));
            s.push_str(&format!(
                "  \"config\": {{\"maxretry\": {}, \"findtime\": {}, \"bantime\": {}, \"recidive_windows\": {}}},\n",
                cfg.maxretry, cfg.findtime, cfg.bantime, cfg.recidive_windows
            ));
            s.push_str(&format!(
                "  \"parsed_events\": {}, \"ignored_lines\": {}, \"ban_count\": {},\n  \"verdicts\": [",
                parsed,
                ignored,
                bans.len()
            ));
            for (i, v) in verdicts.iter().enumerate() {
                if i > 0 { s.push(','); }
                let users: Vec<String> = v.users.iter().map(|u| format!("\"{}\"", json_escape(u))).collect();
                let reasons: Vec<String> = v.reasons.iter().map(|r| format!("\"{}\"", json_escape(r))).collect();
                let kinds: Vec<String> = v.kinds.iter().map(|k| format!("\"{}\"", k)).collect();
                s.push_str(&format!(
                    "\n    {{\"ip\": \"{}\", \"ban\": {}, \"allowlisted\": {}, \"score\": {}, \"total\": {}, \"window_max\": {}, \"invalid\": {}, \"recidive_windows\": {}, \"first_seen\": {}, \"last_seen\": {}, \"bantime\": {}, \"users\": [{}], \"kinds\": [{}], \"reasons\": [{}]}}",
                    v.ip, v.ban, v.allowlisted, v.score, v.total, v.window_max, v.invalid,
                    v.recidive, v.first, v.last, v.bantime, users.join(", "), kinds.join(", "), reasons.join(", ")
                ));
            }
            s.push_str("\n  ]\n}\n");
            s
        }
        "nftables" => {
            let mut s = String::from(
                "# dry-run plan — review manually, nothing was executed\n\
                 # nftables: create once, then add elements\n\
                 nft add table inet fail2ban\n\
                 nft add set inet fail2ban banned4 '{ type ipv4_addr; flags timeout; }'\n\
                 nft add set inet fail2ban banned6 '{ type ipv6_addr; flags timeout; }'\n\
                 nft add chain inet fail2ban input '{ type filter hook input priority -10; }'\n\
                 nft add rule inet fail2ban input ip saddr @banned4 drop\n\
                 nft add rule inet fail2ban input ip6 saddr @banned6 drop\n",
            );
            for v in &bans {
                let set = if v.ip.is_ipv4() { "banned4" } else { "banned6" };
                s.push_str(&format!(
                    "nft add element inet fail2ban {} '{{ {} timeout {}s }}' # score {} {}\n",
                    set, v.ip, v.bantime, v.score, v.reasons.join("; ")
                ));
            }
            if bans.is_empty() { s.push_str("# no bans\n"); }
            s
        }
        "iptables" => {
            let mut s = String::from("# dry-run plan — review manually, nothing was executed\n");
            for v in &bans {
                let cmd = if v.ip.is_ipv4() { "iptables" } else { "ip6tables" };
                s.push_str(&format!(
                    "{} -I INPUT -s {} -j DROP -m comment --comment \"fail2ban-rust score={} bantime={}s\" # remove after {}s: {} -D INPUT -s {} -j DROP\n",
                    cmd, v.ip, v.score, v.bantime, v.bantime, cmd, v.ip
                ));
            }
            if bans.is_empty() { s.push_str("# no bans\n"); }
            s
        }
        _ => {
            // text / plan, ar or en
            let ar = cfg.lang == "ar";
            let mut s = String::new();
            if ar {
                s.push_str(&format!(
                    "خطة حظر (dry-run — لم يُنفَّذ شيء): {} حدثًا محللًا، {} سطرًا متجاهلًا، {} حظرًا مقترحًا\n",
                    parsed, ignored, bans.len()
                ));
            } else {
                s.push_str(&format!(
                    "Ban plan (dry-run — nothing executed): {} events parsed, {} lines ignored, {} proposed ban(s)\n",
                    parsed, ignored, bans.len()
                ));
            }
            for v in verdicts {
                let tag = if v.ban {
                    if ar { "حظر" } else { "BAN" }
                } else if v.allowlisted {
                    if ar { "سماح" } else { "ALLOW" }
                } else if ar { "مراقبة" } else { "WATCH" };
                if ar {
                    s.push_str(&format!(
                        "[{}] {} درجة الخطورة {}/100 — {} محاولة ({} في النافذة)، عودة {}، مدة الحظر {} ثانية، المستخدمون: {}\n",
                        tag, v.ip, v.score, v.total, v.window_max, v.recidive, v.bantime,
                        v.users.iter().cloned().collect::<Vec<_>>().join(",")
                    ));
                } else {
                    s.push_str(&format!(
                        "[{}] {} score {}/100 — {} failures ({} in window), recidive {}, bantime {}s, users: {}\n",
                        tag, v.ip, v.score, v.total, v.window_max, v.recidive, v.bantime,
                        v.users.iter().cloned().collect::<Vec<_>>().join(",")
                    ));
                }
                for r in &v.reasons {
                    s.push_str(&format!("    - {}\n", r));
                }
                if v.ban {
                    if v.ip.is_ipv4() {
                        s.push_str(&format!(
                            "    nft: nft add element inet fail2ban banned4 '{{ {} timeout {}s }}'\n",
                            v.ip, v.bantime
                        ));
                    } else {
                        s.push_str(&format!(
                            "    nft: nft add element inet fail2ban banned6 '{{ {} timeout {}s }}'\n",
                            v.ip, v.bantime
                        ));
                    }
                }
            }
            s
        }
    }
}

// ---------- config file / CLI ----------
fn apply_config_text(cfg: &mut Config, text: &str) -> Result<(), String> {
    // jail.conf-style: [sshd] section, key = value; # and ; comments.
    // Supported: maxretry, findtime, bantime, ignoreip, recidive_windows.
    // Durations accept plain seconds or suffix s/m/h/d (e.g. 10m, 1h).
    let mut in_sshd = true; // keys before any section apply too
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = &line[1..line.len() - 1];
            in_sshd = name == "sshd" || name == "DEFAULT";
            continue;
        }
        if !in_sshd {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("config line {}: expected key = value", n + 1))?;
        let (k, v) = (k.trim(), v.trim());
        match k {
            "maxretry" => cfg.maxretry = v.parse().map_err(|_| format!("config line {}: bad maxretry", n + 1))?,
            "findtime" => cfg.findtime = parse_duration(v).ok_or_else(|| format!("config line {}: bad findtime", n + 1))?,
            "bantime" => cfg.bantime = parse_duration(v).ok_or_else(|| format!("config line {}: bad bantime", n + 1))?,
            "recidive_windows" | "recidive" => {
                cfg.recidive_windows = v.parse().map_err(|_| format!("config line {}: bad recidive", n + 1))?
            }
            "ignoreip" | "allowlist" => {
                cfg.allow.clear();
                for tok in v.split(|c: char| c == ',' || c.is_whitespace()).filter(|t| !t.is_empty()) {
                    cfg.allow.push(parse_cidr(tok).ok_or_else(|| format!("config line {}: bad ignoreip {}", n + 1, tok))?);
                }
            }
            "enabled" | "port" | "logpath" | "backend" | "filter" | "action" => {
                // accepted for jail.conf compatibility, not used by the analyser
            }
            other => return Err(format!("config line {}: unknown key '{}'", n + 1, other)),
        }
    }
    Ok(())
}
fn parse_duration(v: &str) -> Option<i64> {
    let v = v.trim();
    let (num, mult) = match v.chars().last()? {
        's' => (&v[..v.len() - 1], 1),
        'm' => (&v[..v.len() - 1], 60),
        'h' => (&v[..v.len() - 1], 3600),
        'd' => (&v[..v.len() - 1], 86400),
        'w' => (&v[..v.len() - 1], 604800),
        _ => (v, 1),
    };
    let n: i64 = num.trim().parse().ok()?;
    if n < 0 { None } else { Some(n * mult) }
}

const HELP: &str = "\
fail2ban-rust 0.1.0 — original Rust reimplementation of the Fail2ban SSH-jail
kernel. Analyses auth logs and prints a dry-run ban plan. It NEVER executes
firewall commands and never needs sudo.

USAGE:
  fail2ban-rust [OPTIONS] [LOGFILE|-]     (default: stdin)

OPTIONS:
  --config FILE        jail.conf-style config ([sshd] maxretry/findtime/
                       bantime/ignoreip/recidive_windows; durations 600, 10m, 1h)
  --maxretry N         failures in window that trigger a ban (default 5)
  --findtime SECONDS   sliding window (default 600; suffix s/m/h/d allowed)
  --bantime SECONDS    proposed ban duration (default 3600)
  --allow IP/CIDR      allowlist entry, repeatable (default 127.0.0.0/8, ::1/128)
  --recidive N         separate threshold windows that escalate bantime (default 2)
  --year YYYY          year for syslog timestamps without one (default: current)
  --format FMT         text | json | nftables | iptables | plan (default text)
  --json               shortcut for --format json
  --lang en|ar         report language for text format (default en)
  -h, --help           this help
  -V, --version        version

EXIT CODES: 0 = no ban proposed, 2 = ban(s) proposed, 1 = usage/IO error.

EXAMPLES:
  fail2ban-rust /var/log/auth.log
  journalctl -u ssh --since today | fail2ban-rust --maxretry 3 --json -
  fail2ban-rust --config jail.conf --format nftables auth.log > plan.sh  # review first!
";

fn run() -> Result<i32, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = Config::default();
    let mut path: Option<String> = None;
    let mut i = 0;
    let mut allow_overridden = false;
    while i < args.len() {
        let a = args[i].clone();
        let next = |i: &mut usize| -> Result<String, String> {
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing value for {}", a))
        };
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", HELP);
                return Ok(0);
            }
            "-V" | "--version" => {
                println!("fail2ban-rust {}", VERSION);
                return Ok(0);
            }
            "--json" => cfg.format = "json".into(),
            "--config" => {
                let f = next(&mut i)?;
                let text = fs::read_to_string(&f).map_err(|e| format!("cannot read config {}: {}", f, e))?;
                apply_config_text(&mut cfg, &text)?;
            }
            "--maxretry" => cfg.maxretry = next(&mut i)?.parse().map_err(|_| "bad --maxretry".to_string())?,
            "--findtime" => cfg.findtime = parse_duration(&next(&mut i)?).ok_or("bad --findtime")?,
            "--bantime" => cfg.bantime = parse_duration(&next(&mut i)?).ok_or("bad --bantime")?,
            "--recidive" => cfg.recidive_windows = next(&mut i)?.parse().map_err(|_| "bad --recidive".to_string())?,
            "--year" => cfg.year = next(&mut i)?.parse().map_err(|_| "bad --year".to_string())?,
            "--format" => {
                let f = next(&mut i)?;
                if !["text", "json", "nftables", "iptables", "plan"].contains(&f.as_str()) {
                    return Err(format!("bad --format {}", f));
                }
                cfg.format = f;
            }
            "--lang" => {
                let l = next(&mut i)?;
                if l != "en" && l != "ar" {
                    return Err(format!("bad --lang {}", l));
                }
                cfg.lang = l;
            }
            "--allow" | "--allowlist" => {
                let v = next(&mut i)?;
                if !allow_overridden {
                    cfg.allow.clear();
                    allow_overridden = true;
                }
                for tok in v.split(',').filter(|t| !t.trim().is_empty()) {
                    cfg.allow.push(parse_cidr(tok).ok_or_else(|| format!("bad --allow {}", tok))?);
                }
            }
            "-" => path = Some("-".into()),
            s if s.starts_with('-') => return Err(format!("unknown option {} (try --help)", s)),
            s => {
                if path.is_some() {
                    return Err("only one log file allowed".into());
                }
                path = Some(s.to_string());
            }
        }
        i += 1;
    }
    if cfg.maxretry == 0 || cfg.findtime < 0 || cfg.bantime < 0 {
        return Err("maxretry must be >= 1 and times must be >= 0".into());
    }
    let text = match path.as_deref() {
        None | Some("-") => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("cannot read stdin: {}", e))?;
            buf
        }
        Some(p) => fs::read_to_string(p).map_err(|e| format!("cannot read {}: {}", p, e))?,
    };
    let mut events = Vec::new();
    let mut ignored: u64 = 0;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_event(line, cfg.year) {
            Some(e) => {
                if events.len() >= MAX_EVENTS {
                    return Err("too many events (cap 1000000)".into());
                }
                events.push(e);
            }
            None => ignored += 1,
        }
    }
    let parsed = events.len() as u64;
    let verdicts = analyse(&events, &cfg);
    print!("{}", render(&verdicts, &cfg, parsed, ignored));
    Ok(if verdicts.iter().any(|v| v.ban) { 2 } else { 0 })
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> Config {
        let mut c = Config::default();
        c.year = 2026;
        c
    }
    fn log(ip: &str, n: usize, user: &str) -> String {
        (0..n)
            .map(|i| format!("Dec 29 10:00:{:02} host sshd[123]: Failed password for {} from {} port 22 ssh2", i, user, ip))
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn verdicts(text: &str, c: &Config) -> Vec<Verdict> {
        let evs: Vec<Event> = text.lines().filter_map(|l| parse_event(l, c.year)).collect();
        analyse(&evs, c)
    }
    #[test]
    fn bans_at_threshold_not_below() {
        assert!(verdicts(&log("203.0.113.7", 5, "root"), &cfg())[0].ban);
        assert!(!verdicts(&log("203.0.113.7", 4, "root"), &cfg())[0].ban);
    }
    #[test]
    fn window_excludes_old_failures() {
        let mut s = log("203.0.113.7", 4, "root");
        s.push_str("\nDec 29 12:00:00 host sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2");
        assert!(!verdicts(&s, &cfg())[0].ban);
    }
    #[test]
    fn allowlist_cidr_and_mapped_ipv6() {
        let mut c = cfg();
        c.allow = vec![parse_cidr("203.0.113.0/24").unwrap()];
        assert!(!verdicts(&log("203.0.113.7", 9, "root"), &c)[0].ban);
        // ::ffff:127.0.0.1 must hit the default 127.0.0.0/8 allowlist
        let v = verdicts(&log("::ffff:127.0.0.1", 9, "root"), &cfg());
        assert_eq!(v[0].ip.to_string(), "127.0.0.1");
        assert!(!v[0].ban && v[0].allowlisted);
    }
    #[test]
    fn username_ip_spoof_counts_real_source_only() {
        // attacker username is an IP; the real source is after "from"
        let v = verdicts(&log("203.0.113.7", 5, "198.51.100.99"), &cfg());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].ip.to_string(), "203.0.113.7");
    }
    #[test]
    fn log_injection_without_sshd_marker_ignored() {
        let forged = (0..9)
            .map(|i| format!("Dec 29 10:00:{:02} host evil[1]: Failed password for root from 203.0.113.7 port 22 ssh2", i))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(verdicts(&forged, &cfg()).is_empty());
        // no timestamp at all
        assert!(parse_event("Failed password for root from 203.0.113.7 port 22 ssh2", 2026).is_none());
        // marker buried in another service's message (injection)
        let buried = "Dec 29 10:00:00 host cron[1]: user said sshd[123]: Failed password for root from 203.0.113.7 port 22 ssh2";
        assert!(parse_event(buried, 2026).is_none());
        // ANSI / control chars
        assert!(parse_event("Dec 29 10:00:00 host sshd[1]: Failed password for root\u{1b}[31m from 203.0.113.7 port 22 ssh2", 2026).is_none());
    }
    #[test]
    fn strict_ip_rejects_leading_zero_and_overflow() {
        assert!(parse_ip_strict("010.0.0.1").is_none());
        assert!(parse_ip_strict("999.0.0.1").is_none());
        assert!(parse_ip_strict("0x7f.0.0.1").is_none());
        assert!(verdicts(&log("010.0.0.1", 9, "root"), &cfg()).is_empty());
    }
    #[test]
    fn iso_and_syslog_and_kinds() {
        let text = "\
2026-12-29T10:00:00+01:00 host sshd[9]: Invalid user admin from 203.0.113.8 port 22\n\
2026-12-29 09:00:10 host sshd[9]: Failed password for invalid user admin from 203.0.113.8 port 22 ssh2\n\
Dec 29 09:00:20 host sshd[9]: Connection closed by invalid user admin 203.0.113.8 port 22 [preauth]\n\
Dec 29 09:00:30 host sshd[9]: Disconnected from invalid user admin 203.0.113.8 port 22 [preauth]\n\
Dec 29 09:00:40 host sshd[9]: error: maximum authentication attempts exceeded for invalid user admin from 203.0.113.8 port 22 ssh2 [preauth]";
        let v = verdicts(text, &cfg());
        assert_eq!(v[0].total, 5);
        assert!(v[0].ban);
        assert_eq!(v[0].invalid, 5);
    }
    #[test]
    fn recidive_escalates_bantime_and_score_explained() {
        let mut lines = Vec::new();
        for base in [0, 3600] {
            for i in 0..5 {
                let t = base + i;
                lines.push(format!(
                    "Dec 29 {:02}:{:02}:{:02} host sshd[1]: Failed password for invalid user u{} from 203.0.113.9 port 22 ssh2",
                    10 + t / 3600, (t % 3600) / 60, t % 60, i
                ));
            }
        }
        let v = verdicts(&lines.join("\n"), &cfg());
        assert_eq!(v[0].recidive, 2);
        assert_eq!(v[0].bantime, 7200);
        assert!(v[0].score > 50 && v[0].reasons.len() >= 3);
    }
    #[test]
    fn config_jail_style() {
        let mut c = cfg();
        apply_config_text(&mut c, "[sshd]\nmaxretry = 3\nfindtime = 10m\nbantime = 1h\nignoreip = 127.0.0.0/8 10.0.0.0/8\n[apache]\nmaxretry = 99\n").unwrap();
        assert_eq!(c.maxretry, 3);
        assert_eq!(c.findtime, 600);
        assert_eq!(c.bantime, 3600);
        assert_eq!(c.allow.len(), 2);
        assert!(apply_config_text(&mut c, "bogus = 1").is_err());
    }
    #[test]
    fn json_and_nft_rendering_escapes() {
        let v = verdicts(&log("203.0.113.7", 5, "root"), &cfg());
        let mut c = cfg();
        c.format = "json".into();
        let j = render(&v, &c, 5, 0);
        assert!(j.contains("\"ban\": true") && j.contains("\"mode\": \"dry-run\""));
        c.format = "nftables".into();
        assert!(render(&v, &c, 5, 0).contains("nft add element inet fail2ban banned4"));
        c.format = "iptables".into();
        assert!(render(&v, &c, 5, 0).contains("iptables -I INPUT -s 203.0.113.7"));
    }
}
