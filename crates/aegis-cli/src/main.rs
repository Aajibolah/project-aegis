//! `aegisd`: the Project Aegis command line.

mod explain;

use std::{
    fs,
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use aegis_core::{is_protected_path, Rules, SecurityEvent};
use aegis_crypto::{seal, OperatorKeys, RecoveryKeys, UnlockToken};
use aegis_daemon::{
    engine::{Engine, EngineConfig},
    generate_keys,
    run::{run, Options},
    unix_secs, KeySource, Mode, StateDir,
};
use aegis_ml::Detector;
use aegis_platform::simulate::SimulatedResponder;
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;

const DEFAULT_LISTEN: &str = "127.0.0.1:7878";

#[derive(Parser)]
#[command(
    name = "aegisd",
    version,
    about = "Project Aegis adaptive defense daemon"
)]
struct Cli {
    /// Where identity, keys and saved state live.
    #[arg(long, global = true, env = "AEGIS_STATE_DIR")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Server {
    /// Address of the running daemon.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,
}

#[derive(Subcommand)]
enum FleetAction {
    /// Prepare a folder for the fleet server: copies the operator's public key
    /// and writes `fleet.toml` with a fresh admin and viewer token.
    Init {
        /// The operator.pub file (the public half only).
        #[arg(long)]
        operator_pub: PathBuf,
        /// Names of the machines that will report. Each gets its own token.
        #[arg(long)]
        agent: Vec<String>,
    },
    /// Run the server. It speaks plain HTTP: keep it on loopback behind a TLS proxy.
    Serve {
        #[arg(long, default_value = "127.0.0.1:7900")]
        listen: SocketAddr,
        /// Allow a non-loopback address (only if the network in front is encrypted).
        #[arg(long)]
        allow_remote: bool,
    },
    /// Show machines and recent alerts from a running server.
    Status {
        #[arg(long)]
        url: String,
        /// A viewer or admin token.
        #[arg(long)]
        token: String,
    },
    /// Publish a signed policy file to the server.
    Publish {
        #[arg(long)]
        url: String,
        /// An admin token.
        #[arg(long)]
        token: String,
        /// Output of `aegisd policy sign`.
        #[arg(long)]
        policy: PathBuf,
    },
}

#[derive(Subcommand)]
enum SshKeyAction {
    /// Allow an SSH public key (a `.pub` file) to sign unlock and approval tokens.
    Add {
        #[arg(long)]
        pub_file: PathBuf,
    },
    /// List the allowed SSH keys.
    List,
}

#[derive(Subcommand)]
enum AuditAction {
    /// Check the whole chain. Exit code 1 if anything was changed.
    Verify {
        /// The checksum a previous `verify` printed. Catches entries cut off the end.
        #[arg(long)]
        expect_last: Option<String>,
    },
    /// Print the last entries.
    Show {
        #[arg(long, default_value_t = 20)]
        last: usize,
    },
}

#[derive(Subcommand)]
enum TlsAction {
    /// Show what each program is allowed to use.
    List,
    /// Allow a fingerprint for a program (full path).
    Allow { program: String, ja4: String },
    /// Remove one fingerprint, or the whole program when none is given.
    Forget {
        program: String,
        ja4: Option<String>,
    },
    /// Save the list to a file.
    Export { file: PathBuf },
    /// Add the contents of a file to the list. Nothing is removed.
    Import { file: PathBuf },
}

#[derive(Subcommand)]
enum TelemetryAction {
    /// Print the message in full, and say whether anything is being sent.
    Show {
        #[arg(long)]
        rules: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DecoyAction {
    /// List the bait files and whether each is still in place.
    List,
    /// Delete the bait files this daemon planted (only ones still unchanged).
    Remove,
}

#[derive(Subcommand)]
enum VaultAction {
    /// List programs that have copies, and how many files each saved.
    List,
    /// Put back what a program damaged.
    Restore {
        /// The incident whose program's copies to restore.
        #[arg(long)]
        incident_id: String,
        /// Restore under this folder, keeping the original paths, instead of
        /// over the originals. Safer: look first, then copy what you want.
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Delete the copies of programs not seen for a while (done at startup too).
    Purge {
        #[arg(long, default_value_t = 7)]
        days: u64,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Make operator and recovery key pairs. Run this on a machine other than
    /// the one Aegis protects, and copy only the .pub files to it.
    Keygen {
        /// Directory for the four key files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Create machine identity and API token, and install the operator's
    /// public keys.
    Init {
        /// operator.pub made with `aegisd keygen` on another machine.
        #[arg(long, required_unless_present = "generate_keys_here")]
        operator_pub: Option<PathBuf>,
        /// recovery.pub made with `aegisd keygen`. Without it, `seal` is unavailable.
        #[arg(long, requires = "operator_pub")]
        recovery_pub: Option<PathBuf>,
        /// Make the key pairs on this machine, as version 0.1.0 did. The secret
        /// keys then sit on the machine they protect, so an intruder with root
        /// could sign their own unlock. For demos and tests.
        #[arg(long, conflicts_with_all = ["operator_pub", "recovery_pub"])]
        generate_keys_here: bool,
        /// With --generate-keys-here: where to write the secret keys.
        #[arg(long, requires = "generate_keys_here")]
        keys_out: Option<PathBuf>,
    },
    /// Run the daemon. It observes only unless --enforce is given.
    Daemon {
        /// Log decisions without changing anything (the default).
        #[arg(long, conflicts_with = "enforce")]
        dry_run: bool,
        /// Apply containment. Linux only, needs root.
        #[arg(long)]
        enforce: bool,
        /// Use synthetic events; touches nothing on this system.
        #[arg(long)]
        simulate: bool,
        /// Directory to monitor for file writes (repeatable).
        #[arg(long)]
        watch: Vec<PathBuf>,
        /// Rules file (see policy/default-rules.toml).
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Block new connections at tier 1 instead of only alerting.
        #[arg(long)]
        tier1_block_network: bool,
        /// Inline guard (with --enforce, Linux, root): before a suspicious
        /// program opens a file, keep a safe copy; refuse it once suspended.
        /// Adds a short wait to every file open under --watch folders.
        #[arg(long)]
        guard: bool,
        /// Plant bait files in the --watch folders. Nothing legitimate touches
        /// them, so a program that does is suspended at once.
        #[arg(long)]
        decoys: bool,
        /// Read DNS lookups off the wire (Linux, root) to catch tunnelling and
        /// machine-made names. Names only: it cannot say which program asked.
        #[arg(long)]
        dns: bool,
        #[arg(long, default_value = DEFAULT_LISTEN)]
        listen: SocketAddr,
    },
    /// Run or use a fleet server: many machines, one signed policy.
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },
    /// Sign a rules file so agents will accept it (run where the operator key is kept).
    PolicySign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        rules: PathBuf,
        /// Must be higher than the last published version.
        #[arg(long)]
        version: u64,
    },
    /// SSH keys, including hardware keys, that may sign tokens.
    SshKey {
        #[command(subcommand)]
        action: SshKeyAction,
    },
    /// The tamper-evident log of incidents and operator actions.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Send one test alert to everything set up under `notify` in the rules.
    NotifyTest {
        #[arg(long)]
        rules: PathBuf,
    },
    /// The bait files planted by --decoys.
    Decoys {
        #[command(subcommand)]
        action: DecoyAction,
    },
    /// Anonymous counters (off by default). Shows exactly what would be sent.
    Telemetry {
        #[command(subcommand)]
        action: TelemetryAction,
    },
    /// Explain an incident in plain words. Add a model running on this
    /// machine (such as Ollama) for a longer, friendlier explanation.
    Explain {
        /// Incident id. Without it, the newest open one.
        id: Option<String>,
        /// Only the summary Aegis writes itself; no model.
        #[arg(long)]
        no_model: bool,
        /// Model name, for example `llama3.2`.
        #[arg(long, default_value = "llama3.2")]
        model: String,
        /// Where the model server listens. It must be on this machine.
        #[arg(long, default_value = "http://127.0.0.1:11434")]
        model_url: String,
        /// Request format: `ollama`, or `openai` for llama.cpp and LM Studio.
        #[arg(long, value_enum, default_value = "ollama")]
        style: explain::Style,
        #[command(flatten)]
        server: Server,
    },
    /// The TLS fingerprints each program is expected to use.
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },
    /// Safe copies taken by the inline guard, for undoing damage.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Show the running daemon's status.
    Status(Server),
    /// Exit 0 when the daemon is running and healthy, 2 otherwise. For
    /// monitoring: it fails when the engine is stuck or the sensors are
    /// dropping events.
    Check(Server),
    /// List incidents from the running daemon.
    Incidents(Server),
    /// Print the dashboard address, including the access token.
    Dashboard(Server),
    /// Create a signed unlock token (run where the operator key is kept).
    SignUnlock {
        /// The operator.key file.
        #[arg(long, conflicts_with = "ssh_key", required_unless_present = "ssh_key")]
        key: Option<PathBuf>,
        /// Sign with an SSH key instead, such as a YubiKey (`id_ed25519_sk`).
        /// Needs `aegisd ssh-key add` on the protected machine first.
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        #[arg(long)]
        incident_id: String,
        /// Machine id of the protected host, shown by `aegisd status`.
        #[arg(long)]
        machine_id: String,
        /// Lifetime in seconds (at most 3600).
        #[arg(long, default_value_t = 600)]
        ttl: u64,
    },
    /// Create a signed approval that marks the program behind an incident as
    /// safe, so it is no longer watched (run where the operator key is kept).
    SignExempt {
        /// The operator.key file.
        #[arg(long, conflicts_with = "ssh_key", required_unless_present = "ssh_key")]
        key: Option<PathBuf>,
        /// Sign with an SSH key instead, such as a YubiKey (`id_ed25519_sk`).
        /// Needs `aegisd ssh-key add` on the protected machine first.
        #[arg(long)]
        ssh_key: Option<PathBuf>,
        #[arg(long)]
        incident_id: String,
        /// Machine id of the protected host, shown by `aegisd status`.
        #[arg(long)]
        machine_id: String,
        /// Lifetime in seconds (at most 3600).
        #[arg(long, default_value_t = 600)]
        ttl: u64,
    },
    /// Check a token against this machine without using it.
    VerifyToken {
        #[arg(long)]
        token: PathBuf,
    },
    /// Release a contained incident with a signed token.
    EmergencyUnlock {
        #[arg(long)]
        incident_id: String,
        #[arg(long)]
        token: PathBuf,
        #[command(flatten)]
        server: Server,
    },
    /// Encrypt a file to the recovery key. The original is removed.
    Seal {
        file: PathBuf,
        /// The recovery.pub file (defaults to the one in the state directory).
        #[arg(long)]
        recipient: Option<PathBuf>,
    },
    /// Restore a sealed file.
    Unseal {
        file: PathBuf,
        /// The recovery.key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Score recorded events (one JSON SecurityEvent per line) offline.
    Replay {
        file: PathBuf,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Seed for the detector, for repeatable results.
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
}

fn load_rules(path: Option<&Path>) -> Result<Rules> {
    match path {
        Some(p) => {
            let text =
                fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
            Ok(Rules::from_toml(&text)?)
        }
        None => Ok(Rules::default()),
    }
}

fn api(
    state: &StateDir,
    server: &Server,
    method: &str,
    path: &str,
    body: Option<&UnlockToken>,
) -> Result<Value> {
    let token = state.read_text("api.token")?;
    let request = ureq::request(method, &format!("http://{}{path}", server.listen))
        .timeout(std::time::Duration::from_secs(10))
        .set("Authorization", &format!("Bearer {token}"));
    let response = match body {
        Some(b) => request.send_json(b),
        None => request.call(),
    };
    match response {
        Ok(r) => Ok(r.into_json()?),
        Err(ureq::Error::Status(code, r)) => {
            let message = r
                .into_json::<Value>()
                .ok()
                .and_then(|v| v["error"].as_str().map(String::from));
            bail!(
                "daemon refused the request ({code}): {}",
                message.unwrap_or_default()
            )
        }
        Err(e) => bail!("cannot reach the daemon at {}: {e}", server.listen),
    }
}

fn read_token(path: &Path) -> Result<UnlockToken> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).context("not an Aegis unlock token")
}

/// Signs a fresh request with `ssh-keygen -Y sign`, which asks a hardware key
/// for its touch. The private key never reaches this program.
fn ssh_token(
    key: &Path,
    namespace: &str,
    incident: &str,
    machine: &str,
    ttl: u64,
) -> Result<UnlockToken> {
    let payload = UnlockToken::new_payload(incident, machine, unix_secs(), ttl);
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("payload");
    fs::write(&file, &payload)?;
    eprintln!(
        "Signing with {} (touch the key if it blinks)...",
        key.display()
    );
    let status = std::process::Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", namespace, "-f"])
        .arg(key)
        .arg(&file)
        .status()
        .context("cannot run ssh-keygen; is OpenSSH installed?")?;
    if !status.success() {
        bail!("ssh-keygen did not sign");
    }
    let signature = fs::read_to_string(dir.path().join("payload.sig"))?;
    Ok(UnlockToken::from_ssh(payload, signature))
}

async fn fleet(state: &StateDir, action: FleetAction) -> Result<()> {
    match action {
        FleetAction::Init {
            operator_pub,
            agent,
        } => {
            fs::create_dir_all(&state.0)?;
            fs::copy(&operator_pub, state.file("operator.pub"))?;
            let secret = || hex::encode(rand::random::<[u8; 24]>());
            let mut text = String::from(
                "# Tokens for the fleet server. Keep this file private.
# sso_header = \"X-Forwarded-User\"
# [[user]]
# name = \"alice\"
# role = \"admin\"

",
            );
            let mut shown = Vec::new();
            for (name, role) in agent
                .iter()
                .map(|a| (a.as_str(), "agent"))
                .chain([("viewer", "viewer"), ("admin", "admin")])
            {
                let s = secret();
                text.push_str(&format!(
                    "[[token]]
name = \"{name}\"
role = \"{role}\"
secret = \"{s}\"

"
                ));
                shown.push(format!("{role:<7} {name:<16} {s}"));
            }
            aegis_crypto::keys::write_private_file(&state.file("fleet.toml"), text.as_bytes())?;
            println!(
                "Wrote {}. Give each machine its own line:",
                state.file("fleet.toml").display()
            );
            for line in shown {
                println!("  {line}");
            }
        }
        FleetAction::Serve {
            listen,
            allow_remote,
        } => {
            aegis_daemon::fleet::serve(state.clone(), listen, allow_remote).await?;
        }
        FleetAction::Status { url, token } => {
            let get = |path: &str| -> Result<serde_json::Value> {
                Ok(ureq::get(&format!("{}{path}", url.trim_end_matches('/')))
                    .set("Authorization", &format!("Bearer {token}"))
                    .call()?
                    .into_json()?)
            };
            for m in get("/fleet/machines")?.as_array().into_iter().flatten() {
                println!(
                    "{:<20} v{:<8} policy {:<4} alerts {:<4} last seen {}s ago",
                    m["name"].as_str().unwrap_or("?"),
                    m["version"].as_str().unwrap_or("?"),
                    m["policy_version"],
                    m["notices"],
                    unix_secs().saturating_sub(m["last_seen"].as_u64().unwrap_or(0))
                );
            }
            println!(
                "
Recent alerts:"
            );
            for n in get("/fleet/notices")?
                .as_array()
                .into_iter()
                .flatten()
                .take(15)
            {
                println!(
                    "  {} tier {} {} {}",
                    n["machine"].as_str().unwrap_or("?"),
                    n["notice"]["tier"],
                    n["notice"]["binary"].as_str().unwrap_or("?"),
                    n["notice"]["summary"].as_str().unwrap_or("")
                );
            }
        }
        FleetAction::Publish { url, token, policy } => {
            let body: serde_json::Value = serde_json::from_str(&fs::read_to_string(&policy)?)?;
            let r: serde_json::Value =
                ureq::put(&format!("{}/fleet/policy", url.trim_end_matches('/')))
                    .set("Authorization", &format!("Bearer {token}"))
                    .send_json(body)?
                    .into_json()?;
            println!("Published version {}.", r["version"]);
        }
    }
    Ok(())
}

fn ssh_key(state: &StateDir, action: SshKeyAction) -> Result<()> {
    use aegis_crypto::SshKey;
    let path = state.file("operator.ssh.pub");
    match action {
        SshKeyAction::Add { pub_file } => {
            let text = fs::read_to_string(&pub_file)
                .with_context(|| format!("cannot read {}", pub_file.display()))?;
            let keys = SshKey::parse_file(&text).map_err(|e| anyhow::anyhow!("{e}"))?;
            if keys.is_empty() {
                bail!("no key found in {}", pub_file.display());
            }
            let mut all = fs::read_to_string(&path).unwrap_or_default();
            for line in text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            {
                if !all.lines().any(|l| l.trim() == line.trim()) {
                    all.push_str(line.trim());
                    all.push('\n');
                }
            }
            fs::write(&path, all)?;
            println!(
                "Allowed {} key(s). Restart aegisd to load them.",
                keys.len()
            );
        }
        SshKeyAction::List => {
            let text = fs::read_to_string(&path).unwrap_or_default();
            for k in SshKey::parse_file(&text).map_err(|e| anyhow::anyhow!("{e}"))? {
                println!("{}", k.comment);
            }
        }
    }
    Ok(())
}

fn audit(state: &StateDir, action: AuditAction) -> Result<()> {
    use aegis_daemon::audit;
    match action {
        AuditAction::Verify { expect_last } => {
            match audit::verify_file(state, expect_last.as_deref())? {
                Ok(v) => {
                    println!("The audit log is intact: {} entries.", v.entries);
                    println!("Last checksum (keep a copy elsewhere): {}", v.last);
                }
                Err(why) => {
                    eprintln!("The audit log FAILED its check: {why}");
                    std::process::exit(1);
                }
            }
        }
        AuditAction::Show { last } => {
            let text = fs::read_to_string(state.file(audit::FILE)).context("no audit log yet")?;
            let lines: Vec<&str> = text.lines().collect();
            for line in &lines[lines.len().saturating_sub(last)..] {
                if let Ok(e) = serde_json::from_str::<audit::Entry>(line) {
                    println!("{:>5}  {}  {:<14} {}", e.seq, e.at, e.kind, e.detail);
                }
            }
        }
    }
    Ok(())
}

/// The allow list is signed like the other saved state. Changes made here
/// reach a running daemon when it restarts, and a daemon that is learning
/// would write over them, so turn `tls_learn` off first.
fn tls_list(state: &StateDir, action: TlsAction) -> Result<()> {
    use aegis_core::tls::TlsAllow;
    use aegis_daemon::state::Signed;
    const FILE: &str = "tls-allowed.json";
    let mut list = match state.load_signed::<TlsAllow>(FILE)? {
        Signed::Missing => TlsAllow::default(),
        Signed::Valid(l) | Signed::Legacy(l) => l,
        Signed::Tampered(why) => {
            bail!("the saved list failed its check, so it will not be used or changed: {why}")
        }
    };
    let save = |list: &TlsAllow| state.save_signed(FILE, list);
    match action {
        TlsAction::List => {
            if list.is_empty() {
                println!("Nothing is allowed yet. Set tls_learn = true in the rules for a while, or use `aegisd tls allow`.");
            }
            for (program, fingerprints) in list.programs() {
                println!("{program}");
                for f in fingerprints {
                    println!("  {f}");
                }
            }
        }
        TlsAction::Allow { program, ja4 } => {
            if !list.allow(&program, &ja4) {
                bail!("the program must be a full path and the fingerprint a JA4 such as t13d1516h2_8daaf6152771_e5627efa2ab1");
            }
            save(&list)?;
            println!("Allowed. Restart the daemon to use it.");
        }
        TlsAction::Forget { program, ja4 } => {
            if !list.forget(&program, ja4.as_deref()) {
                bail!("that entry is not in the list");
            }
            save(&list)?;
            println!("Removed. Restart the daemon to use it.");
        }
        TlsAction::Export { file } => {
            std::fs::write(&file, list.to_json())?;
            println!("Saved to {}.", file.display());
        }
        TlsAction::Import { file } => {
            let read = TlsAllow::from_json(&std::fs::read_to_string(&file)?)
                .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            list.merge(read);
            save(&list)?;
            println!("Merged. Restart the daemon to use it.");
        }
    }
    Ok(())
}

fn telemetry_show(rules: Option<&Path>) -> Result<()> {
    let rules = load_rules(rules)?;
    rules.validate()?;
    let t = &rules.telemetry;
    if t.enabled {
        println!(
            "Telemetry is ON: a message like this goes to {} every {} hour(s).",
            t.endpoint.as_deref().unwrap_or("(no endpoint)"),
            t.interval_hours
        );
    } else {
        println!("Telemetry is OFF. Nothing is sent. If you turn it on, a message like this would go out:");
    }
    let example = aegis_daemon::telemetry::sample("dry_run", 86_400, 12_345, [2, 0, 0, 1]);
    println!("{}", serde_json::to_string_pretty(&example)?);
    println!("The numbers above are an example. The live message is at GET /api/telemetry on the dashboard port.");
    Ok(())
}

fn notify_test(rules: &Path) -> Result<()> {
    let rules = load_rules(Some(rules))?;
    rules.validate()?;
    let notice = aegis_daemon::notify::Notice {
        at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        machine: "test".into(),
        kind: "incident",
        incident: "test".into(),
        tier: 1,
        score: 0.5,
        binary: "/usr/bin/aegis-test".into(),
        summary: "This is a test alert from `aegisd notify-test`.".into(),
    };
    for failure in aegis_daemon::notify::send_now(&rules.notify, &notice) {
        eprintln!("FAILED: {failure}");
    }
    println!("Sent. Check each destination.");
    Ok(())
}

fn decoys(state: &StateDir, action: DecoyAction) -> Result<()> {
    use aegis_daemon::decoys::Decoys;
    let saved: Vec<(PathBuf, String)> = state.load_json("decoys.json")?.unwrap_or_default();
    let d = Decoys::restore(saved);
    match action {
        DecoyAction::List => {
            if d.is_empty() {
                println!("No decoys are planted.");
            }
            for p in d.paths() {
                println!(
                    "{}  {}",
                    if p.exists() { "present" } else { "missing" },
                    p.display()
                );
            }
        }
        DecoyAction::Remove => {
            println!("Removed {} decoy file(s).", d.remove());
            state.save_json("decoys.json", &Vec::<(PathBuf, String)>::new())?;
        }
    }
    Ok(())
}

fn vault(state: &StateDir, action: VaultAction) -> Result<()> {
    use aegis_platform::vault::{owner, Vault};
    let mut v = Vault::open(&state.file("vault"), u64::MAX, u64::MAX)?;
    match action {
        VaultAction::List => {
            let owners = v.owners();
            if owners.is_empty() {
                println!("The vault is empty.");
            }
            for name in owners {
                let entries = v.entries(&name)?;
                let bytes: u64 = entries.iter().map(|e| e.size).sum();
                let program = entries
                    .first()
                    .map_or_else(String::new, |e| e.binary.display().to_string());
                println!(
                    "{name}  {} file(s), {bytes} bytes  {program}",
                    entries.len()
                );
            }
        }
        VaultAction::Restore { incident_id, to } => {
            let incidents: Vec<aegis_daemon::Incident> =
                state.load_json("incidents.json")?.unwrap_or_default();
            let incident = incidents
                .iter()
                .find(|i| i.id == incident_id)
                .with_context(|| format!("no incident {incident_id} in {}", state.0.display()))?;
            let name = owner(&incident.process);
            let count = v.restore(&name, to.as_deref())?;
            match to {
                Some(dir) => println!("Copied {count} file(s) under {}.", dir.display()),
                None => println!("Restored {count} file(s) over the originals."),
            }
        }
        VaultAction::Purge { days } => {
            let n = v.purge_older_than(std::time::Duration::from_secs(days * 86_400));
            println!("Removed {n} folder(s).");
        }
    }
    Ok(())
}

fn replay(file: &Path, rules: Rules, seed: u64) -> Result<()> {
    let config = EngineConfig {
        rules,
        mode: Mode::DryRun,
        tier1_blocks_network: false,
        machine_id: "replay".into(),
        operator_key: OperatorKeys::generate().signing.verifying_key(),
        ssh_keys: Vec::new(),
        verify_exemptions: false,
    };
    let mut engine = Engine::new(config, Detector::new(seed), Arc::new(SimulatedResponder));
    let reader = BufReader::new(
        fs::File::open(file).with_context(|| format!("cannot open {}", file.display()))?,
    );
    for (number, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: SecurityEvent =
            serde_json::from_str(&line).with_context(|| format!("line {}", number + 1))?;
        engine.handle(&event);
    }
    println!(
        "{} events, {} incident(s)",
        engine.events_total,
        engine.incidents().len()
    );
    for i in engine.incidents() {
        println!(
            "{}  pid {}  {:?}  score {:.2}  {}",
            i.id,
            i.process.pid,
            i.tier,
            i.score,
            i.binary.display()
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let explicit = cli.state_dir.is_some();
    let state = StateDir(cli.state_dir.unwrap_or_else(StateDir::default_path));

    match cli.command {
        Command::Keygen { out } => {
            generate_keys(&out)?;
            println!("Keys written to {}", out.display());
            println!("Copy operator.pub and recovery.pub to the protected machine and run");
            println!("  aegisd init --operator-pub operator.pub --recovery-pub recovery.pub");
            println!("Keep operator.key and recovery.key here, never on the protected machine.");
        }
        Command::Init {
            operator_pub,
            recovery_pub,
            generate_keys_here,
            keys_out,
        } => {
            if generate_keys_here {
                let keys = keys_out.unwrap_or_else(|| state.file("operator-keys"));
                state.initialize(KeySource::GenerateHere { keys_out: &keys })?;
                println!("Initialized {}", state.0.display());
                println!("Secret keys: {}", keys.display());
                println!(
                    "These secret keys are on the machine they protect. Move operator.key and \
                     recovery.key off it, or use `aegisd keygen` elsewhere next time."
                );
            } else {
                let operator_pub = operator_pub.expect("required by the argument parser");
                state.initialize(KeySource::Provided {
                    operator_pub: &operator_pub,
                    recovery_pub: recovery_pub.as_deref(),
                })?;
                println!("Initialized {}", state.0.display());
                if recovery_pub.is_none() {
                    println!("No recovery key installed, so `aegisd seal` is unavailable.");
                }
            }
        }
        Command::Daemon {
            dry_run: _,
            enforce,
            simulate,
            watch,
            rules,
            tier1_block_network,
            guard,
            decoys,
            dns,
            listen,
        } => {
            // A demo needs no setup: it keeps throwaway state in the temp directory.
            let state = if simulate && !explicit {
                let demo = StateDir(
                    std::env::temp_dir().join(format!("aegis-demo-{}", std::process::id())),
                );
                demo.initialize(KeySource::GenerateHere {
                    keys_out: &demo.file("operator-keys"),
                })?;
                let token = demo.read_text("api.token")?;
                eprintln!("\nDemo state: {}", demo.0.display());
                eprintln!(
                    "Operator key: {}",
                    demo.file("operator-keys").join("operator.key").display()
                );
                eprintln!("Dashboard: http://{listen}/#token={token}\n");
                demo
            } else {
                state
            };
            if !simulate && watch.is_empty() {
                tracing::warn!(
                    "no --watch directory given; only network activity will be monitored"
                );
            }
            let mode = if enforce { Mode::Enforce } else { Mode::DryRun };
            run(Options {
                state,
                rules: {
                    let mut r = load_rules(rules.as_deref())?;
                    r.decoys |= decoys;
                    r
                },
                mode,
                tier1_blocks_network: tier1_block_network,
                simulate,
                watch,
                listen,
                guard,
                dns,
            })
            .await?;
        }
        Command::Vault { action } => vault(&state, action)?,
        Command::Decoys { action } => decoys(&state, action)?,
        Command::Audit { action } => audit(&state, action)?,
        Command::NotifyTest { rules } => notify_test(&rules)?,
        Command::Tls { action } => tls_list(&state, action)?,
        Command::Explain {
            id,
            no_model,
            model,
            model_url,
            style,
            server,
        } => {
            if !no_model {
                explain::local_only(&model_url)?;
            }
            let list = api(&state, &server, "GET", "/api/incidents", None)?;
            let list = list.as_array().cloned().unwrap_or_default();
            let incident = explain::choose(&list, id.as_deref())?;
            println!("{}", explain::plain(incident));
            if !no_model {
                match explain::ask(&model_url, &model, style, &explain::prompt(incident)) {
                    Ok(answer) => println!(
                        "Explanation from {model}, running on this machine. A model can be wrong; the facts above come from Aegis.\n\n{answer}"
                    ),
                    Err(e) => println!(
                        "No model explanation: {e}\nStart your local model server, or use --no-model to hide this message."
                    ),
                }
            }
        }
        Command::Telemetry { action } => match action {
            TelemetryAction::Show { rules } => telemetry_show(rules.as_deref())?,
        },
        Command::Status(server) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&api(&state, &server, "GET", "/api/status", None)?)?
            )
        }
        Command::Check(server) => match api(&state, &server, "GET", "/api/status", None) {
            Ok(status) if status["healthy"].as_bool() == Some(true) => println!("ok"),
            Ok(status) => {
                let problems: Vec<&str> = status["problems"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                eprintln!("unhealthy: {}", problems.join("; "));
                std::process::exit(2);
            }
            Err(e) => {
                eprintln!("unhealthy: {e:#}");
                std::process::exit(2);
            }
        },
        Command::Incidents(server) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&api(
                    &state,
                    &server,
                    "GET",
                    "/api/incidents",
                    None
                )?)?
            )
        }
        Command::Dashboard(server) => println!(
            "http://{}/#token={}",
            server.listen,
            state.read_text("api.token")?
        ),
        Command::SignUnlock {
            key,
            ssh_key,
            incident_id,
            machine_id,
            ttl,
        } => {
            let token = match (key, ssh_key) {
                (_, Some(ssh)) => {
                    ssh_token(&ssh, UnlockToken::NS_UNLOCK, &incident_id, &machine_id, ttl)?
                }
                (Some(key), None) => {
                    let keys = OperatorKeys::load(&key)?;
                    UnlockToken::issue(&keys.signing, &incident_id, &machine_id, unix_secs(), ttl)
                }
                (None, None) => unreachable!("the argument parser requires one"),
            };
            println!("{}", serde_json::to_string(&token)?);
        }
        Command::SignExempt {
            key,
            ssh_key,
            incident_id,
            machine_id,
            ttl,
        } => {
            let token = match (key, ssh_key) {
                (_, Some(ssh)) => {
                    ssh_token(&ssh, UnlockToken::NS_EXEMPT, &incident_id, &machine_id, ttl)?
                }
                (Some(key), None) => {
                    let keys = OperatorKeys::load(&key)?;
                    UnlockToken::issue_exempt(
                        &keys.signing,
                        &incident_id,
                        &machine_id,
                        unix_secs(),
                        ttl,
                    )
                }
                (None, None) => unreachable!("the argument parser requires one"),
            };
            println!("{}", serde_json::to_string(&token)?);
        }
        Command::SshKey { action } => ssh_key(&state, action)?,
        Command::Fleet { action } => fleet(&state, action).await?,
        Command::PolicySign {
            key,
            rules,
            version,
        } => {
            let text = fs::read_to_string(&rules)?;
            Rules::from_toml(&text)?.validate()?;
            let keys = OperatorKeys::load(&key)?;
            let policy =
                aegis_crypto::SignedPolicy::sign(&keys.signing, version, unix_secs(), &text);
            println!("{}", serde_json::to_string(&policy)?);
        }
        Command::VerifyToken { token } => {
            let public = OperatorKeys::load_public(&state.file("operator.pub"))?;
            let request = read_token(&token)?.verify(
                &public,
                &state.read_text("machine.id")?,
                unix_secs(),
            )?;
            println!(
                "valid for incident {}, expires in {}s",
                request.incident_id,
                request.expires_at.saturating_sub(unix_secs())
            );
        }
        Command::EmergencyUnlock {
            incident_id,
            token,
            server,
        } => {
            if !incident_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
            {
                bail!("invalid incident id");
            }
            let path = format!("/api/incidents/{incident_id}/unlock");
            api(&state, &server, "POST", &path, Some(&read_token(&token)?))?;
            println!("{incident_id} released");
        }
        Command::Seal { file, recipient } => {
            let recipient = RecoveryKeys::load_public(
                &recipient.unwrap_or_else(|| state.file("recovery.pub")),
            )?;
            let own = state.0.canonicalize().ok();
            let sealed = seal::seal(&file, &recipient, |p| {
                is_protected_path(p) || own.as_ref().is_some_and(|d| p.starts_with(d))
            })?;
            println!("sealed to {}", sealed.display());
        }
        Command::Unseal { file, key } => {
            let keys = RecoveryKeys::load(&key)?;
            println!("restored {}", seal::unseal(&file, &keys.secret)?.display());
        }
        Command::Replay { file, rules, seed } => {
            replay(&file, load_rules(rules.as_deref())?, seed)?
        }
    }
    Ok(())
}
