# Network watch

Aegis already learns each program's normal connections and catches beacons. Two more checks look at the network.

## TLS client fingerprints

On Linux with root, Aegis can work out the JA4 of each outgoing TLS connection. JA4 describes the first message a client sends, so it identifies the TLS library behind a connection even though the rest is encrypted.

```toml
tls_log = true          # log each new fingerprint with its program
tls_blocklist = ["t13d1516h2_8daaf6152771_e5627efa2ab1"]
```

Run with `tls_log` for a while to see what is normal on your machine, then list fingerprints you never want to see, for example ones published for attack tools. A match opens an incident naming the destination and, when the connection is still open, the program. It alerts and does not block.

### An allow list for each program

A block list only catches fingerprints you already know are bad. The allow list works the other way round: it learns what each program normally uses and alerts when a program it knows suddenly uses something new, such as a familiar name running a different TLS library.

1. Set `tls_learn = true` and run normally for a few days. Aegis remembers each program's fingerprints in a signed file (`tls-allowed.json`) and alerts on nothing while learning.
2. Review it with `aegisd tls list`. Remove anything you do not trust with `aegisd tls forget /path/to/program [ja4]`, or add one with `aegisd tls allow /path/to/program ja4`.
3. Set `tls_learn = false` and restart. From then on a listed program using a fingerprint outside its list opens an alert. Programs that are not listed are not judged.

`aegisd tls export file.json` saves the list and `aegisd tls import file.json` merges one in, so a list learned on one machine can be reviewed once and used on others. Changes made with the command reach a running daemon when it restarts, so turn `tls_learn` off first or the daemon will write over them. Because TLS 1.3 encrypts the server's certificate, Aegis cannot read or pin certificates for most connections; the fingerprint is the part it can see.

Limits: software can copy another program's fingerprint, and many programs share one TLS library, so a match is a lead and not proof. QUIC (HTTP/3) is not read. Turned off unless you set one of the two keys.

## Egress lists

For a program that should only talk to a few places, say where. If it connects anywhere else, Aegis blocks its network at once (the second tier), without waiting for a score to build.

```toml
[[egress]]
program = "/usr/local/bin/backup-agent"
allow = ["10.0.0.0/8:443", "203.0.113.7"]
```

Each entry is an address or range, with an optional port: `10.0.0.0/8`, `203.0.113.7`, `10.0.0.0/8:443`, `:443` (any address, one port) or `*`. A program with no list is not restricted. The program is matched by its full path.

## DNS tunnelling and machine-made names

Start with `aegisd daemon --dns` (Linux, root). Aegis reads DNS questions off the network and looks for two things:

- **Tunnelling.** Many different names under one domain in a minute (40 by default, `dns_burst` in the rules), or long names made of random letters, which is how data is smuggled out through DNS.
- **Generated names.** Five or more machine-looking names in a minute, as malware that makes up domains does.

A finding opens one **machine-level** incident ("Suspicious DNS lookups"), and is sent through your alerts. Names under cloud and CDN domains are ignored because they are long and random on purpose.

**Limits.** A packet has no program attached, so Aegis cannot say which program asked, and it cannot freeze anything for this finding. It cannot see DNS over HTTPS or TLS. Set `dns_burst = 0` to turn it off.
