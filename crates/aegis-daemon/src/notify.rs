//! Alerts that reach people: webhooks (including Slack style chat), syslog in
//! RFC 5424, CEF or JSON, and plain SMTP mail.
//!
//! Sending happens on its own thread, so a slow or dead destination can never
//! hold up the engine. A failed send is retried twice and then logged; it is
//! never silent, and the dashboard and the audit log still have the event.

use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpStream, ToSocketAddrs, UdpSocket},
    sync::mpsc::{sync_channel, Receiver, SyncSender},
    thread,
    time::Duration,
};

use aegis_core::Notify;
use serde::Serialize;

/// One thing worth telling people about.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Notice {
    pub at: u64,
    pub machine: String,
    /// `incident`, `escalated`, `released`, `integrity` or `sensor_blind`.
    pub kind: &'static str,
    pub incident: String,
    /// 0 when there is no tier (a release), else 1 to 3.
    pub tier: u8,
    pub score: f64,
    pub binary: String,
    pub summary: String,
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn tier_name(tier: u8) -> &'static str {
    match tier {
        1 => "alert",
        2 => "network block",
        3 => "suspend",
        _ => "info",
    }
}

fn headline(n: &Notice) -> String {
    format!(
        "Aegis on {}: {} ({}) {} - {}",
        one_line(&n.machine),
        n.kind.replace('_', " "),
        tier_name(n.tier),
        one_line(&n.binary),
        one_line(&n.summary)
    )
}

pub fn webhook_body(style: &str, n: &Notice) -> String {
    if style == "slack" {
        // `text` is read by Slack, Mattermost and Teams; Discord wants `content`.
        let line = headline(n);
        serde_json::json!({ "text": line, "content": line }).to_string()
    } else {
        serde_json::to_string(n).expect("a notice always serializes")
    }
}

fn cef_header(text: &str) -> String {
    text.replace('\\', "\\\\").replace('|', "\\|")
}

fn cef_value(text: &str) -> String {
    one_line(text).replace('\\', "\\\\").replace('=', "\\=")
}

/// Common Event Format, understood by ArcSight, Splunk, Microsoft Sentinel,
/// QRadar and Elastic.
pub fn cef(n: &Notice) -> String {
    let severity = match n.tier {
        3 => 9,
        2 => 7,
        1 => 5,
        _ => 2,
    };
    format!(
        "CEF:0|Aegis|aegisd|{}|{}|{}|{}|rt={} dvchost={} fname={} cs1Label=incident cs1={} cn1Label=score cn1={:.2} msg={}",
        env!("CARGO_PKG_VERSION"),
        cef_header(n.kind),
        cef_header(&one_line(&n.summary).chars().take(120).collect::<String>()),
        severity,
        n.at * 1000,
        cef_value(&n.machine),
        cef_value(&n.binary),
        cef_value(&n.incident),
        n.score,
        cef_value(&n.summary),
    )
}

/// RFC 5424, facility 4 (security) and a severity from the tier.
pub fn rfc5424(n: &Notice, format: &str) -> String {
    let severity = match n.tier {
        3 => 2,
        2 => 3,
        1 => 4,
        _ => 6,
    };
    let pri = 4 * 8 + severity;
    let message = match format {
        "cef" => cef(n),
        "json" => webhook_body("json", n),
        _ => headline(n),
    };
    let host = if n.machine.is_empty() {
        "-".to_string()
    } else {
        one_line(&n.machine).replace(' ', "_")
    };
    format!(
        "<{pri}>1 {} {host} aegisd - {} - {message}",
        iso(n.at),
        n.kind
    )
}

/// UTC time as `2026-12-15T08:00:00Z`, without a date library.
fn iso(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn smtp_line(reader: &mut impl BufRead, expect: &str) -> Result<(), String> {
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.is_empty() {
            return Err("the mail server hung up".into());
        }
        // A reply of the form "250-more" continues; "250 done" ends.
        if line.len() >= 4 && line.as_bytes()[3] == b'-' {
            continue;
        }
        return if line.starts_with(expect) {
            Ok(())
        } else {
            Err(format!("mail server said: {}", line.trim()))
        };
    }
}

pub fn send_mail(smtp: &str, from: &str, to: &[String], n: &Notice) -> Result<(), String> {
    let addr = smtp
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("the mail relay has no address")?;
    let stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut say = |text: String, expect: &str, reader: &mut BufReader<TcpStream>| {
        writer
            .write_all(text.as_bytes())
            .map_err(|e| e.to_string())?;
        smtp_line(reader, expect)
    };
    smtp_line(&mut reader, "220")?;
    say("HELO aegisd\r\n".into(), "250", &mut reader)?;
    say(
        format!("MAIL FROM:<{}>\r\n", one_line(from)),
        "250",
        &mut reader,
    )?;
    for rcpt in to {
        say(
            format!("RCPT TO:<{}>\r\n", one_line(rcpt)),
            "250",
            &mut reader,
        )?;
    }
    say("DATA\r\n".into(), "354", &mut reader)?;
    let subject: String = headline(n).chars().take(150).collect();
    // Lines that start with a dot are doubled, as SMTP requires.
    let body: String = format!(
        "Machine: {}\r\nWhen: {}\r\nWhat: {} ({})\r\nProgram: {}\r\nIncident: {}\r\nScore: {:.2}\r\n\r\n{}\r\n",
        one_line(&n.machine),
        iso(n.at),
        n.kind,
        tier_name(n.tier),
        one_line(&n.binary),
        one_line(&n.incident),
        n.score,
        one_line(&n.summary)
    )
    .lines()
    .map(|l| if l.starts_with('.') { format!(".{l}") } else { l.to_string() })
    .collect::<Vec<_>>()
    .join("\r\n");
    say(
        format!(
            "From: {}\r\nTo: {}\r\nSubject: {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n.\r\n",
            one_line(from),
            one_line(&to.join(", ")),
            subject,
            body
        ),
        "250",
        &mut reader,
    )?;
    let _ = say("QUIT\r\n".into(), "221", &mut reader);
    Ok(())
}

fn post(url: &str, style: &str, n: &Notice) -> Result<(), String> {
    ureq::post(url)
        .timeout(Duration::from_secs(10))
        .set("Content-Type", "application/json")
        .send_string(&webhook_body(style, n))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn deliver(cfg: &Notify, n: &Notice) -> Vec<String> {
    let mut failures = Vec::new();
    for url in &cfg.webhooks {
        if let Err(e) = retry(|| post(url, &cfg.webhook_style, n)) {
            failures.push(format!("webhook {}: {e}", host_of(url)));
        }
    }
    if let (Some(url), Some(token)) = (&cfg.fleet_url, &cfg.fleet_token) {
        let sent = retry(|| {
            ureq::post(&format!("{}/fleet/notice", url.trim_end_matches('/')))
                .timeout(Duration::from_secs(10))
                .set("Authorization", &format!("Bearer {token}"))
                .set("Content-Type", "application/json")
                .send_string(&webhook_body("json", n))
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
        if let Err(e) = sent {
            failures.push(format!("fleet {}: {e}", host_of(url)));
        }
    }
    if let Some(target) = &cfg.syslog {
        let message = rfc5424(n, &cfg.syslog_format);
        let sent = UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.send_to(message.as_bytes(), target.as_str()).map(|_| ()))
            .map_err(|e| e.to_string());
        if let Err(e) = sent {
            failures.push(format!("syslog {target}: {e}"));
        }
    }
    if let Some(smtp) = &cfg.smtp {
        if let Err(e) = retry(|| send_mail(smtp, &cfg.email_from, &cfg.email_to, n)) {
            failures.push(format!("mail via {smtp}: {e}"));
        }
    }
    failures
}

/// Sends one notice to every destination now and returns what failed.
pub fn send_now(cfg: &Notify, notice: &Notice) -> Vec<String> {
    deliver(cfg, notice)
}

/// A web address with the path and query removed, because those often carry
/// the secret token of a chat webhook and must not reach the log.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?']).next().unwrap_or("").to_string()
}

fn retry(mut f: impl FnMut() -> Result<(), String>) -> Result<(), String> {
    let mut last = Ok(());
    for attempt in 0..3 {
        last = f();
        if last.is_ok() {
            break;
        }
        if attempt < 2 {
            thread::sleep(Duration::from_secs(2 << attempt));
        }
    }
    last
}

/// Starts the sending thread. Returns `None` when nothing is configured.
pub fn start(cfg: Notify) -> Option<Notifier> {
    if cfg.is_empty() {
        return None;
    }
    let (tx, rx): (SyncSender<Notice>, Receiver<Notice>) = sync_channel(256);
    thread::Builder::new()
        .name("aegis-notify".into())
        .spawn(move || {
            while let Ok(notice) = rx.recv() {
                if notice.tier != 0 && notice.tier < cfg.min_tier {
                    continue;
                }
                for failure in deliver(&cfg, &notice) {
                    tracing::error!("alert not delivered: {failure}");
                }
            }
        })
        .ok()?;
    Some(Notifier { tx })
}

pub struct Notifier {
    tx: SyncSender<Notice>,
}

impl Notifier {
    /// Never blocks; a full queue drops the notice and says so.
    pub fn send(&self, notice: Notice) {
        if self.tx.try_send(notice).is_err() {
            tracing::error!("alert queue is full or stopped; a notice was dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener};

    fn notice() -> Notice {
        Notice {
            at: 1_797_321_600,
            machine: "web-1".into(),
            kind: "incident",
            incident: "abc123".into(),
            tier: 3,
            score: 0.97,
            binary: "/tmp/evil|x=1".into(),
            summary: "suspended; warning signs: decoy_touched\r\nInjected: header".into(),
        }
    }

    #[test]
    fn dates_are_right() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso(1_797_321_600), "2026-12-15T08:00:00Z");
    }

    #[test]
    fn cef_escapes_separators() {
        let line = cef(&notice());
        assert!(line.starts_with("CEF:0|Aegis|aegisd|"));
        assert!(line.contains("fname=/tmp/evil|x\\=1"));
        assert!(!line.contains('\n') && !line.contains('\r'));
        // Header fields never carry a raw pipe from the summary.
        assert_eq!(line.split('|').count(), 8 + 1);
    }

    #[test]
    fn syslog_has_priority_and_one_line() {
        let line = rfc5424(&notice(), "rfc5424");
        assert!(line.starts_with("<34>1 2026-12-15T08:00:00Z web-1 aegisd - incident - "));
        assert!(!line.contains('\n'));
        assert!(rfc5424(&notice(), "cef").contains("CEF:0|"));
    }

    #[test]
    fn webhook_styles() {
        let slack: serde_json::Value =
            serde_json::from_str(&webhook_body("slack", &notice())).unwrap();
        assert!(slack["text"].as_str().unwrap().contains("suspend"));
        let full: serde_json::Value =
            serde_json::from_str(&webhook_body("json", &notice())).unwrap();
        assert_eq!(full["tier"], 3);
        assert_eq!(
            host_of("https://hooks.slack.com/services/T0/B0/SECRET"),
            "hooks.slack.com"
        );
    }

    #[test]
    fn a_webhook_is_delivered_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // The headers and the body can arrive in separate reads.
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let want: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= want {
                        break;
                    }
                }
                assert!(n > 0, "the connection closed early");
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        let cfg = Notify {
            webhooks: vec![format!("http://127.0.0.1:{port}/hook")],
            ..Notify::default()
        };
        assert!(deliver(&cfg, &notice()).is_empty());
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /hook"));
        assert!(request.contains("\"decoy_touched\"") || request.contains("decoy_touched"));
    }

    #[test]
    fn mail_is_sent_with_no_header_injection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            w.write_all(b"220 hi\r\n").unwrap();
            let mut seen = String::new();
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                seen.push_str(&line);
                let reply: &[u8] = if line.starts_with("DATA") {
                    b"354 go\r\n"
                } else if line.starts_with("QUIT") {
                    w.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else if line == ".\r\n" {
                    b"250 queued\r\n"
                } else if seen.contains("DATA") && !line.starts_with('.') {
                    continue;
                } else {
                    b"250 ok\r\n"
                };
                w.write_all(reply).unwrap();
            }
            seen
        });
        send_mail(
            &format!("127.0.0.1:{port}"),
            "aegis@host",
            &["ops@example.com".to_string()],
            &notice(),
        )
        .unwrap();
        let seen = server.join().unwrap();
        assert!(seen.contains("RCPT TO:<ops@example.com>"));
        assert!(seen.contains("Subject: Aegis on web-1"));
        // The newline in the summary did not start a new header line.
        assert!(!seen.contains("\r\nInjected: header"));
    }
}
