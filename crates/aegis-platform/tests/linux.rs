//! Real sensors and containment. Needs root, python3 and nft, so these are
//! ignored by default and run in CI with:
//! `sudo -E cargo test -p aegis-platform --test linux -- --ignored --test-threads=1`
#![cfg(target_os = "linux")]

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use aegis_core::{EventKind, ProcessKey, SecurityEvent, ThreatTier};
use aegis_platform::{procfs, start_sensors, system_responder, EventSink};

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn python(code: &str, args: &[&str]) -> Guard {
    let child = Command::new("python3")
        .arg("-c")
        .arg(code)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    Guard(child)
}

fn key(pid: u32) -> ProcessKey {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    ProcessKey {
        pid,
        start_time: procfs::parse_stat(&text).unwrap().start_time,
    }
}

fn state(pid: u32) -> char {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    text[text.rfind(')').unwrap() + 2..].chars().next().unwrap()
}

/// True when the process sits in a cgroup that the freezer reports frozen.
fn frozen(pid: u32) -> bool {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let Some(root) = procfs::cgroup2_mount(&mountinfo) else {
        return false;
    };
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let rel = procfs::parse_cgroup(&cgroup).unwrap();
    let events =
        std::fs::read_to_string(root.join(rel.trim_start_matches('/')).join("cgroup.events"))
            .unwrap_or_default();
    events.lines().any(|l| l == "frozen 1")
}

fn suspended(pid: u32) -> bool {
    frozen(pid) || state(pid) == 'T'
}

fn read_pid(child: &mut Guard) -> u32 {
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    line.trim().parse().unwrap()
}

fn wait_for(
    events: &mpsc::Receiver<SecurityEvent>,
    wanted: impl Fn(&SecurityEvent) -> bool,
) -> SecurityEvent {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .expect("no matching event within 10s");
        let event = events
            .recv_timeout(left)
            .expect("no matching event within 10s");
        if wanted(&event) {
            return event;
        }
    }
}

#[test]
#[ignore = "needs root"]
fn sensors_report_writes_and_connections() {
    let dir = tempfile::tempdir().unwrap();
    let (tx, rx) = mpsc::sync_channel(4096);
    start_sensors(
        &[dir.path().to_path_buf()],
        EventSink::new(tx, Arc::default()),
    )
    .unwrap();

    let file = dir.path().join("secret.docx.locked");
    let writer = python(
        "import os,sys,time\nwith open(sys.argv[1],'wb') as f: f.write(os.urandom(65536))\ntime.sleep(20)",
        &[file.to_str().unwrap()],
    );
    let event = wait_for(&rx, |e| e.process.pid == writer.0.id());
    match event.kind {
        EventKind::FileWrite {
            entropy,
            bytes,
            ref path,
            ..
        } => {
            assert!(entropy > 7.9, "entropy {entropy}");
            assert_eq!(bytes, 65536);
            assert!(path.ends_with("secret.docx.locked"));
        }
        ref other => panic!("unexpected {other:?}"),
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = python(
        "import socket,sys,time\ns=socket.create_connection(('127.0.0.1',int(sys.argv[1])))\ntime.sleep(20)",
        &[&port.to_string()],
    );
    let _accepted = listener.accept().unwrap();
    let event = wait_for(&rx, |e| e.process.pid == client.0.id());
    assert!(matches!(event.kind, EventKind::NetConnect { port: p, .. } if p == port));
}

#[test]
#[ignore = "needs root and Linux 5.17"]
fn sensors_report_renames_and_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("report.docx"), "text").unwrap();
    let (tx, rx) = mpsc::sync_channel(4096);
    let started = start_sensors(
        std::slice::from_ref(&root),
        EventSink::new(tx, Arc::default()),
    )
    .unwrap();
    assert!(
        started.iter().any(|s| s == "fanotify renames and deletes"),
        "{started:?}"
    );

    let actor = python(
        "import os,sys,time
os.chdir(sys.argv[1])
os.rename('report.docx','report.docx.locked')
os.remove('report.docx.locked')
time.sleep(20)",
        &[root.to_str().unwrap()],
    );
    let pid = actor.0.id();
    let renamed = wait_for(&rx, |e| {
        e.process.pid == pid && matches!(e.kind, EventKind::FileRename { .. })
    });
    assert_eq!(
        renamed.kind,
        EventKind::FileRename {
            from: root.join("report.docx"),
            to: root.join("report.docx.locked"),
        }
    );
    let deleted = wait_for(&rx, |e| {
        e.process.pid == pid && matches!(e.kind, EventKind::FileDelete { .. })
    });
    assert_eq!(
        deleted.kind,
        EventKind::FileDelete {
            path: root.join("report.docx.locked"),
        }
    );
}

#[test]
#[ignore = "needs root"]
fn suspend_freezes_the_tree_and_release_resumes_it() {
    let mut parent = python(
        "import subprocess,time\nc=subprocess.Popen(['sleep','30'])\nprint(c.pid,flush=True)\ntime.sleep(30)",
        &[],
    );
    let child = read_pid(&mut parent);
    let target = key(parent.0.id());
    let responder = system_responder().unwrap();

    let note = responder.contain(target, ThreatTier::Suspend).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(suspended(target.pid) && suspended(child), "{note}");

    // A watchdog or sibling sending SIGCONT must not undo the freezer.
    if frozen(target.pid) {
        let _ = Command::new("kill")
            .args(["-CONT", &target.pid.to_string()])
            .status();
        let _ = Command::new("kill")
            .args(["-CONT", &child.to_string()])
            .status();
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            frozen(target.pid) && frozen(child),
            "SIGCONT undid the freezer"
        );
    }

    responder.release(target).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert!(!suspended(target.pid));
    assert!(!suspended(child));
}

#[test]
#[ignore = "needs root and cgroup v2"]
fn a_double_fork_after_the_first_anomaly_does_not_escape() {
    // The parent waits for a line on stdin, then double-forks a grandchild
    // whose parent becomes init, and prints the grandchild's pid.
    let mut parent = python(
        "import os,sys,time
sys.stdin.readline()
r,w=os.pipe()
if os.fork()==0:
    if os.fork()==0:
        os.write(w,str(os.getpid()).encode()); time.sleep(30); os._exit(0)
    os._exit(0)
os.wait()
print(os.read(r,32).decode(),flush=True)
time.sleep(30)",
        &[],
    );
    let target = key(parent.0.id());
    let responder = system_responder().unwrap();
    // The engine calls prepare at the first anomalous event.
    responder.prepare(target).unwrap();

    let mut input = parent.0.stdin.take().unwrap();
    writeln!(input, "go").unwrap();
    let orphan = read_pid(&mut parent);
    let orphan_key = key(orphan);
    let orphan_parent =
        procfs::parse_stat(&std::fs::read_to_string(format!("/proc/{orphan}/stat")).unwrap())
            .unwrap()
            .ppid;
    assert_ne!(
        orphan_parent, target.pid,
        "the grandchild should have detached"
    );

    responder.contain(target, ThreatTier::Suspend).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let escaped = !frozen(orphan);
    responder.release(target).unwrap();
    let _ = Command::new("kill").arg(orphan.to_string()).status();
    assert!(!escaped, "the detached grandchild was not frozen");
    let _ = orphan_key;
}

#[test]
#[ignore = "needs root and cgroup v2"]
fn sweep_removes_groups_left_by_an_earlier_run() {
    let victim = python("import time\ntime.sleep(20)", &[]);
    let target = key(victim.0.id());
    system_responder().unwrap().prepare(target).unwrap();
    // A new responder stands in for a restarted daemon.
    let fresh = system_responder().unwrap();
    assert!(fresh.sweep(&[]).unwrap() >= 1);
    let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", target.pid)).unwrap();
    assert!(!cgroup.contains("aegis-q-"), "{cgroup}");
}

#[test]
#[ignore = "needs root, cgroup v2 and nft"]
fn network_block_stops_new_connections_until_release() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let mut client = python(
        "import socket,sys\nfor _ in sys.stdin:\n  try:\n    socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=2).close(); print('ok',flush=True)\n  except OSError:\n    print('blocked',flush=True)",
        &[&port],
    );
    let mut input = client.0.stdin.take().unwrap();
    let mut output = BufReader::new(client.0.stdout.take().unwrap());
    let mut attempt = || {
        writeln!(input, "go").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        line.trim().to_string()
    };
    assert_eq!(attempt(), "ok");
    let target = key(client.0.id());
    let responder = system_responder().unwrap();
    responder.contain(target, ThreatTier::NetworkBlock).unwrap();
    let during = attempt();
    responder.release(target).unwrap();
    assert_eq!(during, "blocked");
    assert_eq!(attempt(), "ok");
}

#[test]
#[ignore = "needs root"]
fn refuses_itself_and_stale_identities() {
    let responder = system_responder().unwrap();
    assert!(responder
        .contain(key(std::process::id()), ThreatTier::Suspend)
        .is_err());
    let victim = python("import time\ntime.sleep(20)", &[]);
    let mut stale = key(victim.0.id());
    stale.start_time += 1;
    assert!(responder.contain(stale, ThreatTier::Suspend).is_err());
    assert!(!suspended(victim.0.id()));
    assert!(responder
        .contain(key(victim.0.id()), ThreatTier::Alert)
        .is_err());
}

/// A child that overwrites a file each time it is told to, and says whether
/// the system allowed it.
fn writer(
    path: &str,
) -> (
    Guard,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
) {
    let mut child = python(
        "import sys\nfor _ in sys.stdin:\n  try:\n    f=open(sys.argv[1],'r+b'); f.write(b'GARBAGE!'); f.close(); print('wrote',flush=True)\n  except PermissionError:\n    print('denied',flush=True)",
        &[path],
    );
    let input = child.0.stdin.take().unwrap();
    let output = BufReader::new(child.0.stdout.take().unwrap());
    (child, input, output)
}

fn attempt(
    input: &mut std::process::ChildStdin,
    output: &mut BufReader<std::process::ChildStdout>,
) -> String {
    writeln!(input, "go").unwrap();
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    line.trim().to_string()
}

#[test]
#[ignore = "needs root"]
fn the_inline_guard_copies_then_refuses() {
    use aegis_platform::{
        guard::{GuardMode, GuardTable},
        start_guard,
        vault::{owner, Vault},
    };
    use std::sync::Mutex;

    let work = tempfile::tempdir_in("/tmp").unwrap();
    let file = work.path().join("report.txt");
    std::fs::write(&file, b"original contents").unwrap();
    let vault_dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(Mutex::new(
        Vault::open(&vault_dir.path().join("v"), 1 << 20, 1 << 24).unwrap(),
    ));
    let table = GuardTable::default();
    start_guard(
        &[work.path().to_path_buf()],
        table.clone(),
        Some(vault.clone()),
    )
    .expect("fanotify permission events");

    let (child, mut input, mut output) = writer(file.to_str().unwrap());
    let target = key(child.0.id());

    // Not in the table: nothing is held up or refused.
    assert_eq!(attempt(&mut input, &mut output), "wrote");
    std::fs::write(&file, b"original contents").unwrap();

    // Suspicious: the open is allowed, but only after a copy is taken.
    table.set(target, GuardMode::Vault);
    assert_eq!(attempt(&mut input, &mut output), "wrote");
    let entries = vault.lock().unwrap().entries(&owner(&target)).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let stored = vault_dir
        .path()
        .join("v")
        .join(owner(&target))
        .join(&entries[0].stored);
    assert_eq!(std::fs::read(stored).unwrap(), b"original contents");
    assert_eq!(std::fs::read(&file).unwrap(), b"GARBAGE! contents");

    // Suspended: the open itself is refused, so the file is not touched.
    std::fs::write(&file, b"restored by hand").unwrap();
    table.set(target, GuardMode::Deny);
    assert_eq!(attempt(&mut input, &mut output), "denied");
    assert_eq!(std::fs::read(&file).unwrap(), b"restored by hand");

    // Cleared: back to normal.
    table.clear(target);
    assert_eq!(attempt(&mut input, &mut output), "wrote");
}

/// A program run under another name, so no real account or volume is touched.
fn disguised(program: &str, name: &str, args: &[&str]) -> Guard {
    use std::os::unix::process::CommandExt;
    Guard(
        Command::new(program)
            .arg0(name)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect(program),
    )
}

#[test]
#[ignore = "needs root"]
fn risky_command_lines_are_reported_by_the_kernel() {
    let (tx, rx) = mpsc::sync_channel(4096);
    let started = start_sensors(&[], EventSink::new(tx, Arc::default())).unwrap();
    assert!(
        started.iter().any(|s| s.contains("kernel exec events")),
        "the process connector did not start: {started:?}"
    );
    // `sleep 3` calling itself `useradd`: the name and arguments are what count.
    let child = disguised("sleep", "useradd", &["3"]);
    let event = wait_for(&rx, |e| e.process.pid == child.0.id());
    assert_eq!(
        event.kind,
        EventKind::Exec {
            cmdline: "useradd 3".into()
        }
    );
}

#[test]
#[ignore = "needs root"]
fn sshd_log_lines_reach_the_daemon() {
    let (tx, rx) = mpsc::sync_channel(64);
    let note = aegis_platform::start_ssh(tx).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let message = "Failed password for root from 203.0.113.7 port 22 ssh2";
    let file = ["/var/log/auth.log", "/var/log/secure"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists());
    match file {
        Some(path) => {
            let mut log = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            writeln!(log, "Jan  1 00:00:00 ci sshd[123]: {message}").unwrap();
        }
        None => {
            let sent = Command::new("logger")
                .args(["--id=123", "-t", "sshd", message])
                .status()
                .unwrap();
            assert!(sent.success());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_else(|| panic!("no line within 10s from {note}"));
        let line = rx.recv_timeout(left).expect("no line within 10s");
        if let Some(event) = aegis_core::ssh::parse_auth_line(&line) {
            if event.from.to_string() == "203.0.113.7" {
                assert!(!event.success);
                break;
            }
        }
    }
}

/// A throwaway btrfs filesystem on a file, so no real disk is touched.
#[test]
#[ignore = "needs root"]
fn a_btrfs_snapshot_keeps_the_old_contents() {
    use aegis_core::snapshot::Volume;
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    let mount = dir.path().join("mnt");
    std::fs::create_dir(&mount).unwrap();
    std::fs::File::create(&image)
        .unwrap()
        .set_len(200 * 1024 * 1024)
        .unwrap();
    let run = |program: &str, args: &[&std::ffi::OsStr]| {
        let ok = Command::new(program).args(args).status().expect(program);
        assert!(ok.success(), "{program} {args:?}");
    };
    run("mkfs.btrfs", &["-q".as_ref(), image.as_ref()]);
    run(
        "mount",
        &[
            "-o".as_ref(),
            "loop".as_ref(),
            image.as_ref(),
            mount.as_ref(),
        ],
    );
    let file = mount.join("report.txt");
    std::fs::write(&file, b"before").unwrap();
    let volume = Volume::Btrfs(mount.to_str().unwrap().to_string());
    let made = aegis_platform::snapshot::take(&volume, "aegis-test");
    std::fs::write(&file, b"encrypted").unwrap();
    let kept = made
        .as_ref()
        .map(|p| std::fs::read(format!("{p}/report.txt")));
    let read_only = made
        .as_ref()
        .map(|p| std::fs::write(format!("{p}/new"), b"x").is_err());
    run("umount", &[mount.as_ref()]);
    assert_eq!(kept.unwrap().unwrap(), b"before");
    assert!(read_only.unwrap(), "the snapshot could be written to");
}

#[test]
#[ignore = "needs root"]
fn outgoing_tls_hellos_are_fingerprinted() {
    let (tx, rx) = mpsc::sync_channel(64);
    aegis_platform::start_tls(tx).unwrap();
    // The server only has to accept and hold the connection open.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = python(
        "import socket,ssl,sys\nc=ssl.create_default_context()\nc.check_hostname=False\nc.verify_mode=ssl.CERT_NONE\ns=socket.create_connection(('127.0.0.1',int(sys.argv[1])))\nc.wrap_socket(s,server_hostname='example.test')",
        &[&port.to_string()],
    );
    let held = listener.accept().unwrap();
    let hello = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("no ClientHello within 10s");
    assert!(aegis_core::tls::is_ja4(&hello.ja4), "{}", hello.ja4);
    assert!(hello.ja4.starts_with("t13d"), "{}", hello.ja4);
    assert_eq!(hello.destination.port(), port);
    let program = hello.program.expect("the program was not found");
    assert!(program.to_string_lossy().contains("python"), "{program:?}");
    drop((held, client));
}

/// A throwaway volume group on a file, so no real disk is touched.
#[test]
#[ignore = "needs root"]
fn an_lvm_snapshot_keeps_the_old_contents() {
    use aegis_core::snapshot::Volume;
    let output = |program: &str, args: &[&str]| {
        let out = Command::new(program).args(args).output().expect(program);
        assert!(
            out.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("disk.img");
    std::fs::File::create(&image)
        .unwrap()
        .set_len(300 * 1024 * 1024)
        .unwrap();
    let device = output("losetup", &["--find", "--show", image.to_str().unwrap()]);
    output("vgcreate", &["aegisci", &device]);
    output("lvcreate", &["--name", "data", "--size", "100m", "aegisci"]);
    let origin = "/dev/aegisci/data";
    // Raw writes to the device stand in for files; no filesystem is needed.
    let write = |text: &[u8]| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(origin)
            .unwrap();
        f.write_all(text).unwrap();
        f.sync_all().unwrap();
    };
    write(b"before");
    let made =
        aegis_platform::snapshot::take(&Volume::Lvm("aegisci".into(), "data".into()), "aegis-test");
    write(b"locked");
    let kept = made.as_ref().map(|name| {
        let mut start = [0u8; 6];
        std::io::Read::read_exact(
            &mut std::fs::File::open(format!("/dev/{name}")).unwrap(),
            &mut start,
        )
        .unwrap();
        start
    });
    output("vgremove", &["--force", "aegisci"]);
    output("pvremove", &["--force", &device]);
    output("losetup", &["--detach", &device]);
    assert_eq!(&kept.unwrap(), b"before");
}
