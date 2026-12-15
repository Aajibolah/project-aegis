# Windows and macOS

Aegis is built for Linux first. On Windows and macOS it runs as a **detection-only agent**: it can notice and tell you, but it cannot stop anything.

## What works

Start it with a folder to watch:

```
aegisd daemon --watch C:\Users\me\Documents --decoys
```

It uses the system's own change notifications (ReadDirectoryChangesW on Windows, FSEvents on macOS) and measures the content of changed files the same way the Linux sensor does: entropy at several points in the file, file-type signatures, renames to odd extensions, deletes. Decoy files, the learned baseline, alerts, the audit log, the dashboard and the fleet server all work.

## What does not

- **It cannot say which program did it.** These notifications carry no program. Every change is attributed to one pseudo-program, "host activity", so an incident means "file activity on this machine looks like an attack", not "this program is an attack".
- **It cannot contain anything.** Freezing a program and blocking its network need a signed kernel driver on Windows and Apple's Endpoint Security permission on macOS. The project has neither, so these systems run in dry run only, and `--enforce` is refused.
- **There is no network sensor, no inline guard and no vault** on these systems.
- Only the folders you name with `--watch` are seen.
- **Windows** is tested with real file changes. **macOS is not verified**: the code compiles there, but the one test that makes real file changes saw no event on the macOS CI machine, and nobody has debugged it on a Mac. Treat macOS as not working until that is fixed.

The right way to read this: it is a smoke alarm for those machines, not a sprinkler.
