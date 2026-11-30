// comms-member-daemon — UDS server smoke tests. Real socket, real daemon, real MLS underneath.
// Requests are hand-built JSON (the production Request is deserialize-only, by design).

use crate::ipc::Response;
use crate::MemberDaemon;
use comms_core::identity::EthWallet;
use interprocess::local_socket::prelude::*;
use interprocess::local_socket::Stream;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[test]
fn pipe_name_matches_citrate_core_golden_vector() {
    assert_eq!(
        super::windows_pipe_name("/tmp/citrate/comms/member.sock", &[0x11u8; 32]),
        "citrate-5fcf8fcf99579dd1e993f1710d0595c3-member.sock"
    );
}

/// Connect the client end using the same [`super::endpoint_name`] rule the server binds with, then
/// wrap it in a [`BufReader`] whose `get_mut()` is the write side (the transport is half-duplex).
fn connect_client(path: &Path) -> BufReader<Stream> {
    let path_str = path.to_str().expect("socket path is valid UTF-8");
    let name = super::endpoint_name(path_str).expect("endpoint name");
    let stream = Stream::connect(name).expect("connect");
    BufReader::new(stream)
}

fn tmp_socket(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    p.push(format!("citrate-member-{tag}-{nanos}.sock"));
    p
}

/// Spawn the server on a fresh socket in a background thread; returns (socket_path, bearer).
fn spawn_server(tag: &str) -> (PathBuf, String) {
    let path = tmp_socket(tag);
    let bearer = "b".repeat(64);
    let daemon = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon");
    let p = path.clone();
    let b = bearer.clone();
    std::thread::spawn(move || {
        let _ = super::serve(daemon, &p, &b);
    });
    let start = Instant::now();
    while !path.exists() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(10));
    }
    (path, bearer)
}

#[test]
fn authenticated_client_creates_and_lists_a_group() {
    let (path, bearer) = spawn_server("create");
    let mut reader = connect_client(&path);

    // auth handshake
    writeln!(reader.get_mut(), "{{\"type\":\"auth\",\"token\":\"{bearer}\"}}").unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("ready"), "auth: {line}");

    // createGroup
    line.clear();
    writeln!(reader.get_mut(), "{{\"op\":\"createGroup\",\"name\":\"deals\"}}").unwrap();
    reader.read_line(&mut line).unwrap();
    let gid = match serde_json::from_str::<Response>(line.trim()).unwrap() {
        Response::GroupCreated { id } => id,
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    assert_eq!(gid.len(), 64);

    // listGroups
    line.clear();
    writeln!(reader.get_mut(), "{{\"op\":\"listGroups\"}}").unwrap();
    reader.read_line(&mut line).unwrap();
    match serde_json::from_str::<Response>(line.trim()).unwrap() {
        Response::Groups { groups } => {
            assert_eq!(groups.len(), 1);
            assert_eq!(groups[0].id, gid);
            assert_eq!(groups[0].name, "deals");
        }
        other => panic!("expected Groups, got {other:?}"),
    }

    // roster the new group over the socket → just the owner, as "owner".
    line.clear();
    writeln!(reader.get_mut(), "{{\"op\":\"roster\",\"group\":\"{gid}\"}}").unwrap();
    reader.read_line(&mut line).unwrap();
    match serde_json::from_str::<Response>(line.trim()).unwrap() {
        Response::Roster { members } => {
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].role, "owner");
        }
        other => panic!("expected Roster, got {other:?}"),
    }

    // a malformed group id is an honest Error, never a panic.
    line.clear();
    writeln!(reader.get_mut(), "{{\"op\":\"send\",\"group\":\"nothex\",\"text\":\"hi\"}}").unwrap();
    reader.read_line(&mut line).unwrap();
    assert!(matches!(
        serde_json::from_str::<Response>(line.trim()).unwrap(),
        Response::Error { .. }
    ));
}

#[test]
fn a_wrong_bearer_is_rejected_before_any_request() {
    let (path, _bearer) = spawn_server("badauth");
    let mut reader = connect_client(&path);
    writeln!(reader.get_mut(), "{{\"type\":\"auth\",\"token\":\"{}\"}}", "z".repeat(64)).unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("unauthorized"), "got {line}");
    assert!(!line.contains("ready"));
}

/// Send one JSON request line and read one response line.
fn ask(reader: &mut BufReader<Stream>, req: &str) -> Response {
    writeln!(reader.get_mut(), "{req}").unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str::<Response>(line.trim()).unwrap()
}

fn authed(tag: &str) -> BufReader<Stream> {
    let (path, bearer) = spawn_server(tag);
    let mut reader = connect_client(&path);
    writeln!(reader.get_mut(), "{{\"type\":\"auth\",\"token\":\"{bearer}\"}}").unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("ready"), "auth: {line}");
    reader
}

#[test]
fn set_name_ipc_round_trip() {
    let mut reader = authed("setname");
    let gid = match ask(&mut reader, "{\"op\":\"createGroup\",\"name\":\"garden\"}") {
        Response::GroupCreated { id } => id,
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    let set = format!("{{\"op\":\"setName\",\"group\":\"{gid}\",\"name\":\"Maya\"}}");
    assert_eq!(ask(&mut reader, &set), Response::Ok);
    match ask(&mut reader, &format!("{{\"op\":\"roster\",\"group\":\"{gid}\"}}")) {
        Response::Roster { members } => {
            assert_eq!(members.len(), 1);
            assert_eq!(members[0].name.as_deref(), Some("Maya"));
            assert_eq!(members[0].nick, None);
            assert_eq!(members[0].nick_by, None);
        }
        other => panic!("expected Roster, got {other:?}"),
    }
    // The wire shape is camelCase (the core bridge reads nickBy).
    writeln!(reader.get_mut(), "{{\"op\":\"roster\",\"group\":\"{gid}\"}}").unwrap();
    let mut raw = String::new();
    reader.read_line(&mut raw).unwrap();
    assert!(raw.contains("\"nickBy\":null"), "{raw}");
    assert!(raw.contains("\"name\":\"Maya\""), "{raw}");
    // An empty name clears it.
    let clear = format!("{{\"op\":\"setName\",\"group\":\"{gid}\",\"name\":\"\"}}");
    assert_eq!(ask(&mut reader, &clear), Response::Ok);
    match ask(&mut reader, &format!("{{\"op\":\"roster\",\"group\":\"{gid}\"}}")) {
        Response::Roster { members } => assert_eq!(members[0].name, None),
        other => panic!("expected Roster, got {other:?}"),
    }
}

#[test]
fn set_nick_ipc_reports_refusal() {
    let mut reader = authed("setnick");
    let gid = match ask(&mut reader, "{\"op\":\"createGroup\",\"name\":\"garden\"}") {
        Response::GroupCreated { id } => id,
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    let me = match ask(&mut reader, "{\"op\":\"whoami\"}") {
        Response::Whoami { address } => address,
        other => panic!("expected Whoami, got {other:?}"),
    };
    // The owner cannot nickname itself: an honest Error, never a panic.
    let req = format!("{{\"op\":\"setNick\",\"group\":\"{gid}\",\"member\":\"{me}\",\"nick\":\"Boss\"}}");
    match ask(&mut reader, &req) {
        Response::Error { message } => assert!(message.contains("nickname"), "{message}"),
        other => panic!("expected the refusal, got {other:?}"),
    }
    // Nor anyone who is not a member.
    let stranger = format!("0x{}", "ab".repeat(20));
    let req = format!("{{\"op\":\"setNick\",\"group\":\"{gid}\",\"member\":\"{stranger}\",\"nick\":\"X\"}}");
    assert!(matches!(ask(&mut reader, &req), Response::Error { .. }));
}

#[cfg(unix)]
#[test]
fn the_peer_uid_decision_fails_closed() {
    assert!(super::peer_uid_decision(0, 501, 501));
    assert!(!super::peer_uid_decision(0, 502, 501), "another uid");
    assert!(!super::peer_uid_decision(-1, 501, 501), "credentials not readable");
    assert!(!super::peer_uid_decision(0, 0, 501), "root is another uid too");
}

#[cfg(unix)]
#[test]
fn a_same_uid_client_passes_the_peer_check() {
    let (path, _) = spawn_server("peer-same");
    let reader = connect_client(&path);
    // The server's view of this connection is our own uid; this end sees the same process.
    assert!(super::peer_uid_matches(reader.get_ref()));
}

/// Env var that turns this test binary into the foreign-uid client of
/// [`foreign_uid_rejected`]: `<socket path>|<bearer>`.
#[cfg(unix)]
const FOREIGN_CLIENT_ENV: &str = "CITRATE_MEMBER_TEST_FOREIGN_CLIENT";

/// Runs only as the child of [`foreign_uid_rejected`]: connect, present the right bearer, print the
/// server's first line (empty when it closed the connection without answering).
#[cfg(unix)]
#[test]
#[ignore]
fn foreign_uid_client_child() {
    let Ok(arg) = std::env::var(FOREIGN_CLIENT_ENV) else {
        return;
    };
    let (path, bearer) = arg.split_once('|').expect("path|bearer");
    let mut reader = connect_client(Path::new(path));
    let _ = writeln!(reader.get_mut(), "{{\"type\":\"auth\",\"token\":\"{bearer}\"}}");
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    println!("FOREIGN-REPLY:{}", line.trim());
}

/// A process running as another uid that can reach the socket (here the socket is opened up to
/// 0666 on purpose) and even holds the bearer is closed before any request is read. Needs root to
/// start the child as another uid; skipped (with a note) otherwise.
#[cfg(unix)]
#[test]
fn foreign_uid_rejected() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("foreign_uid_rejected: skipped, needs root to run a client as another uid");
        return;
    }
    let dir = tempfile::tempdir().expect("dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let path = dir.path().join("member.sock");
    let bearer = "c".repeat(64);
    let daemon = MemberDaemon::new(EthWallet::generate(), "relay.test", 1000).expect("daemon");
    let (p, b) = (path.clone(), bearer.clone());
    std::thread::spawn(move || {
        let _ = super::serve(daemon, &p, &b);
    });
    let start = Instant::now();
    while !path.exists() && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("open up");
    // The child runs this test binary, copied where another uid may execute it.
    let exe = dir.path().join("client-bin");
    std::fs::copy(std::env::current_exe().expect("exe"), &exe).expect("copy exe");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod exe");
    let run = |uid: u32| {
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "server::server_tests::foreign_uid_client_child",
                "--ignored",
                "--nocapture",
            ])
            .current_dir(dir.path())
            .env(FOREIGN_CLIENT_ENV, format!("{}|{bearer}", path.display()))
            .uid(uid)
            .output()
            .expect("child");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        stdout
            .lines()
            .find_map(|l| l.strip_prefix("FOREIGN-REPLY:"))
            .map(str::to_string)
            .unwrap_or_else(|| panic!("child printed no reply: {stdout}"))
    };
    // Control: the same uid with the same bearer is answered "ready".
    assert_eq!(run(0), r#"{"type":"ready"}"#);
    // uid 65534 (nobody): closed without a word, not even "unauthorized".
    assert_eq!(run(65534), "");
}
