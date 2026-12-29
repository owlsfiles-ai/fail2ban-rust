use std::io::Write;
use std::process::{Command, Stdio};

fn run(args: &[&str], stdin: &str) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fail2ban-rust"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}
fn log(n: usize) -> String {
    (0..n).map(|i| format!("Dec 29 10:00:{:02} h sshd[1]: Failed password for root from 203.0.113.7 port 22 ssh2\n", i)).collect()
}
#[test]
fn stdin_ban_exit_2_json() {
    let (code, out) = run(&["--year", "2026", "--json", "-"], &log(5));
    assert_eq!(code, 2);
    assert!(out.contains("\"ban_count\": 1"), "{}", out);
}
#[test]
fn stdin_clean_exit_0_arabic() {
    let (code, out) = run(&["--year", "2026", "--lang", "ar", "-"], &log(2));
    assert_eq!(code, 0);
    assert!(out.contains("dry-run"), "{}", out);
}
#[test]
fn bad_option_exit_1() {
    let (code, _) = run(&["--nope"], "");
    assert_eq!(code, 1);
}
#[test]
fn nftables_plan_is_text_only() {
    let (code, out) = run(&["--year", "2026", "--format", "nftables", "-"], &log(6));
    assert_eq!(code, 2);
    assert!(out.contains("nothing was executed"));
    assert!(out.contains("203.0.113.7 timeout 3600s"));
}
