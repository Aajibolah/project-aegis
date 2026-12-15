# Troubleshooting

## First checks

```bash
sudo aegisd check                          # ok, or the reason it is not
sudo systemctl status aegisd
sudo journalctl -u aegisd -n 100 --no-pager
```

## It says "renames and deletes NOT observed"

Rename and delete monitoring needs Linux 5.17 or later and a filesystem that supports file handles. Write monitoring still works. Upgrade the kernel, or accept the gap. Some warning signs (odd renames) then cannot be seen.

## "cannot enforce on this system" or a fanotify error

Live monitoring and enforcement need root and Linux. Check `uname -r`, and that the service runs as root. Containers and some hardened kernels block fanotify.

## "Events dropped" keeps growing, or a "Sensors dropped events" incident appears

The sensors are producing events faster than Aegis can handle, so some activity is not scored. Causes: watching a very busy folder, a very busy machine, or an attacker flooding on purpose. Narrow `--watch` to the folders that matter, and add [folder exceptions](#/docs/false-alarms) for noisy build output.

## Too many false alarms

- First check you are past the learning phase, and that it has seen a normal week.
- Use [Approve program](#/docs/false-alarms) for programs you recognise, or an exempt folder for noisy output.
- Raise `streak_threshold` or `tier1_at` a little, one at a time. See [Configuration](#/docs/configuration).

## A program I need is frozen

Release it with a signed token (see [Containment](#/docs/containment)). If you cannot sign because the key is lost, a root user can still end the frozen program. Then reinstall with new keys.

## The dashboard says "Disconnected" or asks for a token

The daemon may be stopped, or the token changed after a reinstall. Run `aegisd dashboard` for a fresh link.

## "The saved baseline was discarded"

An "integrity" incident means a saved file failed its checksum. If you did not touch the state folder, it may be disk corruption, or a restore that put old files back with a new key. Look at who had access, then acknowledge the incident. Aegis learns again from scratch in the meantime.

## An approval is refused

The message says why. Shells and scripting languages cannot be approved. A file in a folder a normal user can write to cannot be approved either: move the program to a root-owned folder.

## Upgrading

Upgrades from 0.2.x need nothing. Upgrading from 0.1.0 needs new keys and a rewritten exemption list; see the [migration notes](https://github.com/Aajibolah/project-aegis/blob/main/docs/MIGRATION.md).

## Removing Aegis

```bash
sudo ./install.sh --uninstall            # keeps /var/lib/aegis
sudo ./install.sh --uninstall --purge    # also deletes saved state
```

Uninstall refuses while any program is contained, because removing the daemon would leave it frozen with nothing to release it. Release it first, or use `--force`.
