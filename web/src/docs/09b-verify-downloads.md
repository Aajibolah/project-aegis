# Verifying a download

Every release from 0.4.0 comes with three ways to check it.

1. **Checksums.** `SHA256SUMS` lists the hash of each file. `sha256sum -c SHA256SUMS` checks them.
2. **A signed build statement.** GitHub signs a statement that each archive was built by the project's release workflow from a named commit. Check it with the GitHub CLI:
   ```
   gh attestation verify aegisd-v{{VERSION}}-x86_64-unknown-linux-gnu.tar.gz --repo Aajibolah/project-aegis
   ```
3. **A parts list.** `aegisd-sbom.spdx.json` lists every library built into the program (an SBOM, in SPDX format), so you can check it against a vulnerability database.

The release workflow also installs each Linux archive on a clean machine and runs it before anything is published.

## Not done yet

- **Package repositories** (apt, dnf, Homebrew, winget). They need a hosting account and signing keys held by the project, which do not exist yet.
- **An outside security audit.** Nobody outside the project has reviewed the code. Until someone has, treat Aegis as a strong early preview, not as audited software.
