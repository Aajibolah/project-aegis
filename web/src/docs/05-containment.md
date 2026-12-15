# Containment, the guard and the vault

When a program earns a tier, Aegis responds. All of this happens only in **enforce** mode, on Linux, as root. In dry run, Aegis writes down what it would have done and changes nothing.

## The three tiers

| Tier | Score | What happens |
|---|---|---|
| Alert | 0.50 – 0.74 | You are told. With `--tier1-block-network`, the program's new connections are also blocked. |
| Network block | 0.75 – 0.89 | New outbound connections from the program and its children are dropped (nftables), which cuts it off from a remote controller. Existing connections are not cut. |
| Suspend | 0.90 – 1.00 | The program and everything it started are frozen. |

## How freezing works, and why it sticks

At a program's **first** odd event, Aegis moves it into a private control group (`aegis-q-<pid>-<start>`). Anything it starts afterwards lands in the same group, even a child that detaches by double forking. To suspend, Aegis uses the cgroup v2 **freezer**, which another program cannot undo by sending SIGCONT. On systems without cgroup v2 it falls back to SIGSTOP, which can be undone, and says so.

Containment survives restarts of the daemon: contained programs stay frozen until released.

## Releasing a contained program

A release needs a token signed with your **operator key**, which never lives on the protected machine. So an intruder with control of the machine cannot release their own program.

```bash
aegisd status                       # shows the machine id
aegisd incidents                    # shows incident ids
# where the operator key is kept:
aegisd sign-unlock --key operator.key --incident-id inc-… --machine-id … > token.json
# on the protected machine, or paste into the dashboard:
sudo aegisd emergency-unlock --incident-id inc-… --token token.json
```

A token works once, only for the incident and the machine it names, and for at most an hour.

## The inline guard (optional)

Normally Aegis learns about a write after it has happened, then reacts. The **inline guard** asks the kernel to wait for Aegis's answer before each file is opened, for programs Aegis has flagged:

- From the program's **first odd event**, every file it opens is **copied to the vault first**, then the open is allowed.
- Once the program is **suspended**, its file opens are **refused**.

Turn it on with `aegisd daemon --enforce --guard --watch /home`, or add `--guard` to `AEGIS_OPTS` in `/etc/aegis/aegisd.env`.

How it avoids hurting the machine:

- A program that is not flagged is answered at once.
- Aegis's own file opens are always allowed.
- A copy that takes over two seconds is abandoned and the open is allowed.
- If too many copies are waiting, new opens are allowed without a copy.
- If the daemon dies, the kernel allows everything still waiting.

**The cost:** every file open under the watched folders makes a short stop at Aegis. That is why it is off by default. Test it on your workload first.

**What it is not:** it is not eBPF and does not see opens outside the watched folders. Files the program changed **before** its first odd event are not covered.

## The vault

Copies are kept in `/var/lib/aegis/vault`, one folder per flagged program, one copy per file. Limits (in the rules file): files over 256 MiB are skipped, the whole vault stays within 2 GiB, and folders are removed after 7 days.

```bash
sudo aegisd vault list
sudo aegisd vault restore --incident-id inc-… --to /tmp/recovered   # look first
sudo aegisd vault restore --incident-id inc-…                       # overwrite the originals
sudo aegisd vault purge --days 7
```

Restoring to a separate folder first, then copying back what you want, is the safe way. Restoring over the originals replaces whatever is there now.
