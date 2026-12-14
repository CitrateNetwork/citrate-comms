//! Owner decision 2026-12-14: the shipped comms-member-daemon always creates post-quantum
//! groups. This runs the real binary (the one `cargo build -p comms-member-daemon` makes, with
//! the features a release build uses) and checks that it refuses to start when
//! `CITRATE_COMMS_PQ_MLS` asks for classic groups, naming the variable, before it serves.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A throwaway test key (never a real identity).
const TEST_SEED: &str = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";

fn run_daemon(pq_env: Option<&str>) -> (Option<std::process::ExitStatus>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let bearer = dir.path().join("bearer");
    std::fs::write(&bearer, "test-bearer-token").expect("bearer file");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_comms-member-daemon"));
    cmd.env_clear()
        .env("CITRATE_MEMBER_SOCKET", dir.path().join("m.sock"))
        .env("CITRATE_MEMBER_BEARER_FILE", &bearer)
        .env("CITRATE_MEMBER_SEED", TEST_SEED)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(v) = pq_env {
        cmd.env("CITRATE_COMMS_PQ_MLS", v);
    }
    let mut child = cmd.spawn().expect("spawn comms-member-daemon");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(s) => break Some(s),
            None if Instant::now() >= deadline => {
                // Still serving: stop it so the test can report.
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    (status, err)
}

#[test]
fn the_shipped_daemon_refuses_to_start_with_the_classic_opt_out() {
    for off in ["0", "false", "off"] {
        let (status, err) = run_daemon(Some(off));
        let status = status.unwrap_or_else(|| {
            panic!("CITRATE_COMMS_PQ_MLS={off}: the daemon kept serving; stderr: {err}")
        });
        assert!(!status.success(), "CITRATE_COMMS_PQ_MLS={off}: {err}");
        assert!(err.contains("CITRATE_COMMS_PQ_MLS"), "{off}: {err}");
        assert!(!err.contains("serving on"), "{off}: {err}");
    }
}

#[test]
fn the_shipped_daemon_serves_with_the_default() {
    // Unset and the explicit on value both start and keep serving.
    for on in [None, Some("1")] {
        let (status, err) = run_daemon(on);
        assert!(status.is_none(), "{on:?}: exited {status:?}; stderr: {err}");
        assert!(err.contains("serving on"), "{on:?}: {err}");
    }
}
