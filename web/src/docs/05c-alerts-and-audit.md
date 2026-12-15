# Alerts, audit log and restore

## Alerts that reach people

By default Aegis only shows incidents on the dashboard. Add a `[notify]` section to your rules file and it also sends them out. Sending runs on its own thread, so a dead chat server can never slow detection down. A failed send is retried twice, then written to the daemon log as an error.

```toml
[notify]
webhooks = ["https://hooks.slack.com/services/T000/B000/XXXX"]
webhook_style = "slack"        # or "json" for the whole record
syslog = "siem.example.com:514" # UDP
syslog_format = "cef"          # rfc5424, cef or json
smtp = "127.0.0.1:25"          # plain SMTP relay, no login, no TLS
email_from = "aegis@myhost"
email_to = ["ops@example.com"]
min_tier = 1                   # 1 alert, 2 network block, 3 suspend
```

- **Chat:** the `slack` style works for Slack, Mattermost, Teams and Discord webhooks.
- **SIEM:** `cef` is understood by Splunk, ArcSight, Microsoft Sentinel, QRadar and Elastic. `rfc5424` is plain syslog.
- **Mail:** goes to a relay you trust. There is no login and no encryption, so point it at the machine itself or your local network.
- You get one message when an incident opens and one each time its tier goes up, not one per event. Releases and approvals are always sent.

Test it before you need it: `aegisd notify-test --rules rules.toml`.

## The audit log

Every notice (incident opened, tier raised, released, approved, saved state failed its check, sensors overrun) is also written to `audit.log` in the state folder. Each line carries a checksum of itself and of the line before it, using the same key as the signed baseline (which can live in the TPM).

```
aegisd audit verify          # checks the whole chain
aegisd audit show --last 20
```

If a line was changed, removed or moved, `verify` names the line and exits with code 1. If the daemon starts and finds a broken log, it keeps the old file aside as `audit.broken-<time>` and starts a new chain that says so.

**What it cannot do.** Someone who can read the key can write a new valid log. And cutting lines off the end leaves a shorter log that still checks out. To cover that, `verify` prints the last checksum: copy it somewhere an attacker cannot reach, and later run `aegisd audit verify --expect-last <checksum>`.

## One-click restore

When the inline guard (`--guard`) copied files before stopping a program, the incident shows **Restore N saved files**. It copies them to `restored/<incident id>` inside the state folder with their original paths, so you can look first. Putting them back over the originals is a command, `aegisd vault restore --incident-id ID`, run as root, because writing over files is more than the dashboard token should be able to do.
