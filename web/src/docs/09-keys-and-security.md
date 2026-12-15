# Keys and security

## Two keys, two jobs

`aegisd keygen` makes two pairs of keys. Each pair has a **secret** half (the `.key` file) and a **public** half (the `.pub` file).

| Pair | Used for | Where each half goes |
|---|---|---|
| **Operator** | Signing tokens that release a program or approve one. | Secret: your own safe place, never on the protected machine. Public: the protected machine. |
| **Recovery** | Sealing files, so only you can open them. | Same. |

The protected machine only holds the **public** halves. It can check that a token is genuine, but it cannot make one. That is the whole point: someone who takes over the machine cannot release their own program or approve their own malware.

**Back up the secret keys somewhere offline.** If you lose the operator key, Aegis cannot release a contained program. A root user can still stop a frozen program, and you can reinstall with new keys (`install.sh --uninstall --force`, then install again).

## Signing with a hardware key

Instead of (or as well as) the operator key file, a YubiKey or any FIDO2 key that OpenSSH supports can sign unlock and approval tokens. The private key never leaves the device, and every signature needs a touch.

```
ssh-keygen -t ed25519-sk -f ~/.ssh/aegis_sk        # once, on your own computer
aegisd ssh-key add --pub-file aegis_sk.pub         # on the protected machine, then restart aegisd
aegisd sign-unlock --ssh-key ~/.ssh/aegis_sk --incident-id ID --machine-id M
```

The signature is made with `ssh-keygen -Y sign`, so the touch prompt comes from OpenSSH. Aegis checks the signature itself. A signature made for an unlock cannot approve a program, and the other way round, because each is signed under its own name (`aegis-unlock-v1`, `aegis-exempt-v1`). For a hardware key the touch flag must be set.

**Tested:** ordinary `ssh-ed25519` keys, with signatures made by the real OpenSSH. **Not yet tested on a physical key:** the `sk-ssh-ed25519@openssh.com` path follows the OpenSSH specification and is covered by tests built from it, but nobody has run it against a real YubiKey yet. RSA and ECDSA keys are refused.

## What a signed token proves

A token is a short message ("release incident X on machine Y, valid until T") signed with your operator key (Ed25519). The daemon checks the signature, the machine, the incident, the expiry (at most an hour), and that it has not been used before. Release tokens and approval tokens use different signing purposes, so one cannot stand in for the other.

## The dashboard password

The dashboard needs a token that only root can read (`/var/lib/aegis/api.token`). It listens only on the machine itself, rejects requests with a foreign `Host` header (which blocks a web page from reaching it through DNS tricks), and sends a strict content policy. Its token can look at everything and **withdraw** approvals, but it cannot release a program, approve one, or change rules. Those need your key.

## Signed saved state

The learned baseline and the list of approved programs are saved with a checksum (HMAC-SHA256). If a file does not match at startup, it is **discarded**, the detectors learn again, and an **"integrity" incident** is opened until you acknowledge it with a signed token. Files from 0.2.x without a checksum are accepted once and signed.

Where the signing key lives:

- By default, in `/var/lib/aegis/baseline.key`, readable by root only. This catches corruption, and edits made by anyone who is not root.
- Better, as a **systemd credential sealed to the machine's TPM**, so the key is never on disk in the clear and a copied or edited disk image cannot be made to pass. The file `packaging/aegisd-tpm.conf` in the release has the steps. It needs systemd 250 or later and a TPM 2.0. This route has not yet been tried on real TPM hardware.

## What Aegis does not protect against

- **An attacker with root.** They can stop the daemon, or edit the machine until it no longer sees them. Aegis raises the bar and shortens the time; it is not a barrier against someone who already owns the machine.
- **Attacks it has not seen.** It has been tested on imitation attacks, not real malware.
- **Slow, quiet damage** that stays below its warning-sign rules.
- **Programs that exit instantly**, because their identity is read after the event.
- **Connections shorter than the 250 ms sampling interval.**
- **Existing connections.** Network blocking stops new ones only.
- **Windows and macOS.** Live protection is Linux only.

## Reporting a problem

Use the repository's [issues](https://github.com/Aajibolah/project-aegis/issues) for bugs. Report security problems privately through the repository's Security tab.
