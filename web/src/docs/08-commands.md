# Command reference

The program is called `aegisd`. Add `--help` to any command for its options. Commands that talk to the running daemon use `--listen` (default `127.0.0.1:7878`). Commands that read saved state use `--state-dir` (default `/var/lib/aegis`).

## Set up

| Command | What it does |
|---|---|
| `aegisd keygen --out DIR` | Makes the operator and recovery key pairs. **Run it on another machine.** Refuses to overwrite keys. |
| `aegisd init --operator-pub F [--recovery-pub F]` | Creates the machine identity and API token, and installs your public keys. The installer does this for you. |
| `aegisd init --generate-keys-here [--keys-out DIR]` | Trials only: makes the keys on this machine. |

## Run

| Command | What it does |
|---|---|
| `aegisd daemon --watch DIR [--enforce] [--guard]` | Runs the daemon. Observes only unless `--enforce` is given. |
| `aegisd daemon --simulate` | Runs with pretend events and throwaway state. Touches nothing. Works on every system. |

## Inspect

| Command | What it does |
|---|---|
| `aegisd status` | The daemon's status as JSON, including the machine id. |
| `aegisd check` | Prints `ok` and exits 0 when healthy; exits 2 and says why when the engine is stuck or sensors are dropping events. Good for monitoring. |
| `aegisd incidents` | Lists incidents. |
| `aegisd explain [ID] [--no-model] [--model NAME] [--model-url URL] [--style ollama\|openai]` | Explains an incident in plain words, using a model on this machine if one is running. See [Explain an incident](#/docs/alerts-and-audit). |
| `aegisd dashboard` | Prints the dashboard link with its token. |
| `aegisd replay FILE [--rules F] [--seed N]` | Scores recorded events (one JSON event per line) offline. |

## Decide (run where the operator key is kept)

| Command | What it does |
|---|---|
| `aegisd sign-unlock --key operator.key --incident-id ID --machine-id M [--ttl S]` | Prints a token that releases a contained program. Lives at most one hour. |
| `aegisd sign-exempt --key operator.key --incident-id ID --machine-id M [--ttl S]` | Prints a token that approves the program behind an incident. |
| `aegisd verify-token --token FILE` | Checks a token against this machine without using it. |
| `aegisd emergency-unlock --incident-id ID --token FILE` | Sends a release token to the running daemon. |

## Recover

| Command | What it does |
|---|---|
| `aegisd vault list` | Programs that have safe copies. |
| `aegisd vault restore --incident-id ID [--to DIR]` | Puts the copies back, under `DIR` or over the originals. |
| `aegisd vault purge [--days N]` | Removes old copies. |
| `aegisd seal FILE [--recipient recovery.pub]` | Encrypts a file to the recovery key and removes the original. Manual only: the daemon never seals anything. |
| `aegisd unseal FILE --key recovery.key` | Restores a sealed file. |

## The installer

`install.sh` is in the release archive.

```bash
sudo ./install.sh --operator-pub F [--recovery-pub F] [--watch DIR]... [--binary PATH]   # install or upgrade
sudo ./install.sh --uninstall [--purge] [--force]                                        # remove
```

A new install only observes. Upgrades keep your settings. Uninstall refuses while any program is contained unless you add `--force`, and `--purge` also deletes the state folder.
