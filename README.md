# fail2ban-rust — Fail2ban SSH-jail kernel, reimplemented in Rust

[![Release](https://img.shields.io/github/v/release/owlsfiles-ai/fail2ban-rust)](https://github.com/owlsfiles-ai/fail2ban-rust/releases)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)

**Download (Linux x86_64, ready to run):**
[fail2ban-rust-v0.1.0-linux-x86_64.tar.gz](https://github.com/owlsfiles-ai/fail2ban-rust/releases/download/v0.1.0/fail2ban-rust-v0.1.0-linux-x86_64.tar.gz)
· [All releases](https://github.com/owlsfiles-ai/fail2ban-rust/releases)
· [Source (tar.gz)](https://github.com/owlsfiles-ai/fail2ban-rust/archive/refs/tags/v0.1.0.tar.gz)

An **original, clean-room reimplementation** of the core SSH-jail idea of
[Fail2ban](https://www.fail2ban.org/) (upstream 1.1.1, GPL-2.0-or-later) in
Rust. No upstream code was copied; behaviour was rederived from the
public concept (scan auth logs, count failures per IP in a time window,
propose bans). A parity twin exists: [fail2ban-blood](https://github.com/owlsfiles-ai/fail2ban-blood) (Blood).

> **Safety by design:** this tool only *analyses* logs and prints a
> **dry-run ban plan**. It never executes firewall commands, never calls
> sudo, and needs no root. nftables/iptables output is text for a human to
> review and apply manually.

## Install & use immediately

```sh
tar xzf fail2ban-rust-v0.1.0-linux-x86_64.tar.gz
cd fail2ban-rust
./fail2ban-rust --help
./fail2ban-rust /var/log/auth.log
journalctl -u ssh --since today | ./fail2ban-rust --maxretry 3 --json -
./fail2ban-rust --config examples/jail.conf examples/auth.log
./fail2ban-rust --lang ar examples/auth.log          # Arabic report
./fail2ban-rust --format nftables auth.log > plan.sh # review plan.sh before running anything
```

Exit codes: `0` no ban proposed · `2` ban(s) proposed · `1` usage/IO error
(so cron/systemd timers and shell scripts can branch on it).

## What it does

- Parses real sshd auth-log formats: syslog (`Dec 29 10:00:01 host sshd[123]: …`,
  also `sshd-session`) and ISO-8601 (`2026-12-29T10:00:00+01:00 …`), from a
  file or stdin.
- Recognises `Failed password`, `Failed publickey`, `Invalid user`,
  `Connection closed/reset by`, `Disconnected from …`, and
  `error: maximum authentication attempts exceeded`.
- Sliding window + threshold (`--findtime`/`--maxretry`), allowlist
  IP/CIDR v4+v6 (`--allow`, repeatable), **recidive** escalation across
  separate windows (bantime × windows), and an **explained severity score
  0–100** per IP (window pressure, distinct usernames, invalid-user ratio,
  recidive) in English or Arabic.
- Output: human text (en/ar), JSON, or a manual nftables / iptables plan.
- jail.conf-style config: see [`examples/jail.conf`](examples/jail.conf)
  (`maxretry`, `findtime = 10m`, `bantime = 1h`, `ignoreip`, `recidive_windows`).

Example:

```
$ ./fail2ban-rust --config examples/jail.conf examples/auth.log
Ban plan (dry-run — nothing executed): 6 events parsed, 1 lines ignored, 1 proposed ban(s)
[BAN] 203.0.113.7 score 50/100 — 5 failures (5 in window), recidive 1, bantime 3600s, users: admin,oracle,root,test
    - 5 failures in a 600s window (threshold 5) (+20)
    - 4 distinct usernames (+15)
    - mostly invalid users 3/5 (+15)
    nft: nft add element inet fail2ban banned4 '{ 203.0.113.7 timeout 3600s }'
[ALLOW] 127.0.0.1 score 4/100 — 1 failures (1 in window), recidive 0, bantime 3600s, users: root
```

## Hardening (red-teamed before release)

- The IP is taken **only from its syntactic slot** (`… from <IP> port <n>`),
  never from the username — an IP-shaped username cannot frame a third party.
- Lines without a genuine `sshd[pid]:` marker directly after the hostname
  are ignored, so log injection through another service's message, or a
  marker buried in attacker text, does not count.
- Strict IP parsing: leading-zero IPv4 (`010.0.0.1`), overflow octets, hex
  forms and zone ids are rejected. IPv4-mapped IPv6 (`::ffff:127.0.0.1`,
  `::ffff:7f00:1`) is normalised to IPv4, so it cannot bypass an IPv4
  allowlist.
- Control/ANSI characters drop the line; line length and event count are
  capped; usernames are validated and JSON-escaped.

## Scope & honest limits

Complete for its declared scope — a log analyser + dry-run ban planner —
but it is **not** a drop-in replacement for upstream Fail2ban: there is no
daemon, no live tailing/journal backend, no automatic firewall execution or
unban timer, and only the sshd jail is implemented (no Apache/Postfix/…
filters, no `fail2ban-client`). Syslog timestamps carry no year or timezone:
the current year is assumed (`--year` overrides) and times are treated as
UTC. Applying the generated plan, and removing rules after `bantime`, is a
manual, reviewed step.

## Build from source

```sh
cargo build --release   # std only, zero dependencies
cargo test --release
```

## License & provenance

GPL-2.0-or-later (see [LICENSE](LICENSE)), matching upstream Fail2ban's
licence. This is an independent reimplementation, not affiliated with or
endorsed by the Fail2ban project.

Developed by an AI agent (Muse) with human review — تصريح: طُوِّر هذا
المشروع بواسطة وكيل ذكاء اصطناعي بمراجعة بشرية.

---

# بالعربية

**fail2ban-rust** إعادة كتابة أصلية من الصفر لنواة سجن SSH في Fail2ban
(الإصدار العلوي 1.1.1، GPL-2.0-or-later) بلغة Rust، دون نسخ أي
كود من المشروع الأصلي. أداة مكتملة لنطاقها المعلن: تحليل سجلات
المصادقة واقتراح خطة حظر **dry-run فقط** — لا تنفّذ جدارًا ناريًا أبدًا
ولا تحتاج sudo، وأوامر nftables/iptables نصّ يراجعه الإنسان ويطبّقه
يدويًا إن شاء.

**تنزيل مباشر (لينكس x86_64):**
[fail2ban-rust-v0.1.0-linux-x86_64.tar.gz](https://github.com/owlsfiles-ai/fail2ban-rust/releases/download/v0.1.0/fail2ban-rust-v0.1.0-linux-x86_64.tar.gz)

```sh
tar xzf fail2ban-rust-v0.1.0-linux-x86_64.tar.gz
cd fail2ban-rust
./fail2ban-rust /var/log/auth.log
./fail2ban-rust --lang ar examples/auth.log
journalctl -u ssh --since today | ./fail2ban-rust --maxretry 3 --json -
```

المزايا: صيغ syslog وISO-8601، ملف أو stdin، نافذة منزلقة وعتبة، قائمة
سماح IP/CIDR، تصعيد recidive عبر نوافذ منفصلة، درجة خطورة مفسَّرة
0–100 لكل IP بالعربية أو الإنجليزية، إعدادات jail.conf، ومخرجات
نص/JSON/nftables/iptables. أكواد الخروج: 0 لا حظر، 2 حظر مقترح،
1 خطأ استعمال.

الحدود بصدق: لا daemon ولا تنفيذ تلقائي ولا إلغاء حظر مؤقّت، وسجن
sshd فقط؛ ليست بديلًا كاملًا عن Fail2ban العلوي. الترخيص
GPL-2.0-or-later، والتطوير بواسطة وكيل ذكاء اصطناعي بمراجعة بشرية.
