# What is Aegis?

## The name

In Greek myth the **aegis** was the shield of Zeus and Athena, a protective covering carried into battle. It did not attack anyone. It stood between the god and whatever was coming. That is the job of this tool: sit between your machine and an attack, and take the hit while you decide what to do.

Aegis is also the name of the project, **Project Aegis**, and the program you run is called `aegisd`, the "d" meaning daemon, a program that runs quietly in the background.

## Breaking it down

Aegis is made of a few parts. Each one has a plain job.

| Part | What it does | Where to read more |
|---|---|---|
| **Sensors** | Watch files, programs, network connections, DNS, SSH logins and commands, as the system does them. | [How it works](#/docs/how-it-works) |
| **Baseline** | Learns what normal looks like on this machine, so unusual things stand out. | [How it works](#/docs/how-it-works) |
| **Scoring** | Turns many small signs into one score. One odd event is ignored. A streak is not. | [Algorithms](#/docs/algorithms) |
| **Containment** | Answers in steps: alert, block new connections, freeze the program. You can release it. | [Containment](#/docs/containment) |
| **Evidence** | A tamper-evident audit log and, if you turn it on, snapshots and a vault of file copies. | [Alerts and audit](#/docs/alerts-and-audit) |
| **Keys** | You make the keys on your own computer. Only you can release a frozen program. | [Keys and security](#/docs/keys-and-security) |
| **Fleet** (optional) | One page for many machines, with rules you sign. | [Fleet](#/docs/fleet) |

## Why it was built

Ransomware and hidden remote-control tools work fast. Once one starts, a few minutes can be enough to encrypt a machine or copy its data out. Most people only find out when the files are already gone.

Many security tools answer that by sending your activity to someone else's cloud, where it is analysed and a verdict comes back. That works for some people. For others it means handing over a record of everything their machines do, depending on a connection and a vendor, and trusting a system they cannot read.

Aegis was built the other way round:

- **On your machine.** It watches, decides and acts locally. There is no account and no Aegis cloud.
- **Open to read.** It is open source, so you can check what it does before you let it freeze a program.
- **Careful by default.** It starts in watch-only mode. It needs a streak of bad behaviour before it acts, protects system folders, and its freezing can only be undone with a key that you hold.
- **Honest about limits.** It has only been tested against imitation attacks so far. It is an early preview, not your only protection.

## What it is not

It is not antivirus, and it does not scan for known malware files. It watches behaviour. It does not replace backups, updates or good passwords. And it cannot yet promise to stop a real attack, because that has not been proven.
