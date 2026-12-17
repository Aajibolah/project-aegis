//! Taking read-only snapshots. Aegis only ever creates them, never deletes
//! them, so they use space until you remove them.

use aegis_core::snapshot::Volume;

use crate::PlatformError;

/// Folder inside a btrfs subvolume that holds its snapshots.
pub const BTRFS_FOLDER: &str = ".aegis-snapshots";

/// Creates a snapshot called `tag` and returns where it is.
pub fn take(volume: &Volume, tag: &str) -> Result<String, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let failed = |e: String| PlatformError::Failed(e);
        let (mut command, made) = match volume {
            Volume::Btrfs(path) => {
                let folder = format!("{path}/{BTRFS_FOLDER}");
                std::fs::create_dir_all(&folder).map_err(|e| failed(e.to_string()))?;
                let target = format!("{folder}/{tag}");
                let mut c = Command::new("btrfs");
                c.args(["subvolume", "snapshot", "-r", path, &target]);
                (c, target)
            }
            Volume::Lvm(group, volume) => {
                // A snapshot that fills up is dropped by LVM, so it is given a
                // tenth of the volume. A thin volume needs no size at all.
                let thin = Command::new("lvs")
                    .args([
                        "--noheadings",
                        "-o",
                        "segtype",
                        &format!("{group}/{volume}"),
                    ])
                    .output()
                    .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "thin");
                let mut c = Command::new("lvcreate");
                c.args(["--snapshot", "--permission", "r", "--name", tag]);
                if !thin {
                    c.args(["--extents", "10%ORIGIN"]);
                }
                c.arg(format!("{group}/{volume}"));
                (c, format!("{group}/{tag}"))
            }
            Volume::Zfs(name) => {
                let target = format!("{name}@{tag}");
                let mut c = Command::new("zfs");
                c.args(["snapshot", &target]);
                (c, target)
            }
        };
        let out = command.output().map_err(|e| failed(e.to_string()))?;
        if !out.status.success() {
            return Err(failed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(made)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (volume, tag);
        Err(PlatformError::Unsupported("volume snapshots"))
    }
}
