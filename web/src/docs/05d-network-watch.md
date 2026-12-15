# Network watch

Aegis already learns each program's normal connections and catches beacons. Two more checks look at the network.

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

## Not built yet

Fingerprinting the TLS handshake of connections (JA3/JA4) to spot known malware families is still on the roadmap.
