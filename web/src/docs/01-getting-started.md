# Getting started

Aegis is a program that watches what other programs do on a computer, learns what normal looks like, and steps in when one starts behaving like ransomware or a hidden remote-control tool. It runs only on your own machines. There is no account, no cloud and no data sent anywhere.

> **Early preview.** It has only been tested against imitation attacks, not real malware. Try it in watch-only mode on a machine you can afford to break. Do not rely on it as your only protection.

## Try it in two minutes, on any computer

The simulator uses pretend events and touches nothing on your system.

1. Download the file for your system from the [latest release](https://github.com/Aajibolah/project-aegis/releases/latest) and unpack it.
2. Run `aegisd daemon --simulate`.
3. Open the address it prints. It looks like `http://127.0.0.1:7878/#token=…`.
4. Press **Ransomware sweep**. After a few seconds an incident appears, the program is marked as suspended, and you can try **Release** or **Approve program** on it.

The Windows program is not code-signed, so your system may show a warning. macOS downloads are paused for now. Live protection works on Linux only; Windows can run the simulator.

## Install on Linux

You need systemd, kernel 5.17 or later (older kernels still work, but renames and deletes are not seen), and `nft` if you want connection blocking.

**Step 1. Make your keys, on your own computer** (not the one you are protecting):

```bash
./aegisd keygen --out aegis-keys
```

Keep the `.key` files there, somewhere safe. Aegis needs them to release a contained program. Copy only `operator.pub` and `recovery.pub` to the machine you want to protect.

**Step 2. Install, on the protected machine:**

```bash
curl -LO https://github.com/Aajibolah/project-aegis/releases/latest/download/SHA256SUMS
curl -LO https://github.com/Aajibolah/project-aegis/releases/download/v{{VERSION}}/aegisd-v{{VERSION}}-x86_64-unknown-linux-gnu.tar.gz
sha256sum --check --ignore-missing SHA256SUMS
mkdir aegis && tar -xzf aegisd-v*-x86_64-unknown-linux-gnu.tar.gz -C aegis
sudo ./aegis/install.sh --operator-pub operator.pub --recovery-pub recovery.pub --watch /home
sudo aegisd check
sudo aegisd dashboard
```

Use the `aarch64` file on ARM machines. The installer only observes at first. For a trial on a throwaway machine, replace the two key options with `--generate-keys-here`. That puts the secret keys on the machine itself, which an intruder could use, so never do it on a machine that matters.

## Watch first, then enforce

A new install is in **dry run**: Aegis records what it would have done and changes nothing. Leave it that way for at least a week and look at the incidents. If they are all things you understand, switch to enforcing:

```bash
sudo nano /etc/aegis/aegisd.env     # add --enforce to AEGIS_OPTS
sudo systemctl restart aegisd
```

You can also add `--guard` there to turn on the [inline guard](#/docs/containment).

## The first hour

Aegis spends its first moments learning. Each model must see 2,000 normal events before it can contain anything, and the dashboard shows the progress. During this time nothing is contained by the models, although events with a clear attack sign are never learned as normal.

## What next

- [How it works](#/docs/how-it-works): the path of one event.
- [The dashboard](#/docs/dashboard): every panel and button.
- [Handling false alarms](#/docs/false-alarms): approve a program or a folder.
- [Keys and security](#/docs/keys-and-security): who can do what, and what Aegis cannot protect against.
