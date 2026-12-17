//! Which volumes to snapshot when a program is contained. An entry is
//! `btrfs:/path/to/subvolume`, `zfs:pool/dataset` or `lvm:group/volume`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Volume {
    Btrfs(String),
    Zfs(String),
    /// Volume group and logical volume.
    Lvm(String, String),
}

impl Volume {
    pub fn parse(spec: &str) -> Option<Self> {
        match spec.split_once(':')? {
            ("btrfs", path) if path.starts_with('/') && !path.split('/').any(|p| p == "..") => {
                Some(Self::Btrfs(path.trim_end_matches('/').to_string()))
            }
            // The name is passed to `zfs`, so nothing that could read as an
            // option or a second snapshot name.
            ("zfs", name)
                if name.starts_with(|c: char| c.is_ascii_alphabetic())
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_.-:/".contains(c)) =>
            {
                Some(Self::Zfs(name.to_string()))
            }
            ("lvm", name) => {
                let plain = |p: &str| {
                    p.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                        && p.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c))
                };
                let (group, volume) = name.split_once('/')?;
                (plain(group) && plain(volume)).then(|| Self::Lvm(group.into(), volume.into()))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_plain_volume_names() {
        assert_eq!(
            Volume::parse("btrfs:/srv/data/"),
            Some(Volume::Btrfs("/srv/data".into()))
        );
        assert_eq!(
            Volume::parse("zfs:tank/home"),
            Some(Volume::Zfs("tank/home".into()))
        );
        assert_eq!(
            Volume::parse("lvm:vg0/home"),
            Some(Volume::Lvm("vg0".into(), "home".into()))
        );
        for bad in [
            "btrfs:relative",
            "btrfs:/a/../b",
            "zfs:-r",
            "zfs:tank@x",
            "zfs:tank home",
            "lvm:/dev/x",
            "lvm:vg",
            "lvm:vg/-n",
            "lvm:vg/a/b",
            "/srv",
        ] {
            assert_eq!(Volume::parse(bad), None, "{bad}");
        }
    }
}
