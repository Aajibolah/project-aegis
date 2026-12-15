# Handling false alarms

Sometimes a harmless program looks like an attack: a backup tool that reads and compresses everything, a build that writes thousands of files, a sync client. Aegis gives you three ways to deal with that, from narrowest to widest.

## 1. Release it (this once)

If a program was contained and you want it to carry on this time only, **Release** it. It is left alone until it exits. If it starts again and behaves the same, it will be contained again.

## 2. Approve the program (every time)

**Approve program** on an incident tells Aegis to stop watching that program for good, as long as the file is unchanged.

1. Press **Approve program** on the incident.
2. Run the command shown, **where your operator key is kept**:

   ```bash
   aegisd sign-exempt --key operator.key --incident-id inc-… --machine-id …
   ```
3. Paste the result into the box and confirm.

What happens: any open incidents from the same program are released, the program's file is fingerprinted (SHA-256), and its events are ignored from then on. If the file changes, for example after an update or if an intruder replaces it, the approval stops applying and the program is watched again. The approval is kept across restarts.

**Why it needs a signature.** An approval makes Aegis blind to a program. If the dashboard password alone could do it, malware that found the password could approve itself. A signature from your offline key cannot be forged on the protected machine. An unlock token cannot be used as an approval, or the other way round.

**What cannot be approved:**

- **Shells and scripting languages**, such as python, perl, node, bash, cmd and powershell. Approving one would approve every script it runs, ransomware included. Approve the specific tool the script drives instead, or use a folder exception.
- **Files a normal user could replace**, or that sit in a folder a normal user can write to. An approval on such a file would not be safe. Install the program in a root-owned folder such as `/usr/local/bin` and approve it there.

**Taking it back.** Under **Approved programs**, press **Watch again**. This needs no signature, because it only makes Aegis stricter.

## 3. Exempt a folder

For build output or scratch space that many programs write to, ignore the folder instead. In `/etc/aegis/rules.toml`:

```toml
exempt_folders = ["/home/me/project/target", "/srv/scratch"]
```

Then restart the daemon (`sudo systemctl restart aegisd`).

Rules for folders:

- Nothing that happens inside is watched, whatever program does it. Keep them narrow.
- A folder must be at least two levels deep. `/`, `/home` and `/var` are refused.
- Names are matched whole: `/srv/build` does not cover `/srv/build-secrets`.
- A rename **out of** an exempt folder is still watched.
- This setting lives in a file only root can edit, so it needs no signature.

## 4. Exempt a program in the rules file

For programs you know in advance, list them in `rules.toml` with their full path and, ideally, a hash:

```toml
[[exempt]]
path = "/usr/local/bin/backup-agent"
sha256 = "…64 lowercase hex characters…"
```

The same safety rules apply: root-owned, not writable by others, and the hash must match if given. Get the hash with `sha256sum /usr/local/bin/backup-agent`. Because package updates change the hash, add it only if you want a specific build.
