//! Parser for fanotify directory-entry events (`FAN_REPORT_DFID_NAME`). It is
//! plain byte handling, so it is built and tested on every platform.

/// `fanotify_event_metadata` mask bits used here.
pub const DELETE: u64 = 0x200;
pub const OVERFLOW: u64 = 0x4000;
pub const RENAME: u64 = 0x1000_0000;

const METADATA_LEN: usize = 24;
const VERSION: u8 = 3;
const INFO_DFID_NAME: u8 = 2;
const INFO_OLD_DFID_NAME: u8 = 10;
const INFO_NEW_DFID_NAME: u8 = 12;
/// The kernel's `MAX_HANDLE_SZ`.
const MAX_HANDLE: usize = 128;

/// A name inside a directory that is identified by a file handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub fsid: [u8; 8],
    pub handle_type: i32,
    pub handle: Vec<u8>,
    pub name: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DirEvent {
    pub mask: u64,
    pub pid: i32,
    /// The deleted entry, or the name before a rename.
    pub from: Option<Entry>,
    /// The name after a rename.
    pub to: Option<Entry>,
}

fn bytes<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn entry(record: &[u8]) -> Option<Entry> {
    // header (4), fsid (8), handle_bytes (4), handle_type (4), handle, name
    let fsid = bytes::<8>(record, 4)?;
    let len = u32::from_ne_bytes(bytes(record, 12)?) as usize;
    if len > MAX_HANDLE {
        return None;
    }
    let handle_type = i32::from_ne_bytes(bytes(record, 16)?);
    let handle = record.get(20..20 + len)?.to_vec();
    let rest = &record[20 + len..];
    let name = rest[..rest.iter().position(|&b| b == 0)?].to_vec();
    Some(Entry {
        fsid,
        handle_type,
        handle,
        name,
    })
}

fn event(data: &[u8]) -> Option<DirEvent> {
    let metadata_len = u16::from_ne_bytes(bytes(data, 6)?) as usize;
    let mut out = DirEvent {
        mask: u64::from_ne_bytes(bytes(data, 8)?),
        pid: i32::from_ne_bytes(bytes(data, 20)?),
        ..DirEvent::default()
    };
    let mut records = data.get(metadata_len..)?;
    while records.len() >= 4 {
        let len = u16::from_ne_bytes(bytes(records, 2)?) as usize;
        if len < 4 || len > records.len() {
            break;
        }
        let record = &records[..len];
        match record[0] {
            INFO_DFID_NAME | INFO_OLD_DFID_NAME => out.from = entry(record),
            INFO_NEW_DFID_NAME => out.to = entry(record),
            _ => {}
        }
        records = &records[len..];
    }
    Some(out)
}

/// Splits one `read` from the fanotify descriptor into events. Parsing stops at
/// the first malformed length rather than guessing.
pub fn parse(mut data: &[u8]) -> Vec<DirEvent> {
    let mut out = Vec::new();
    while data.len() >= METADATA_LEN {
        let len = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if len < METADATA_LEN || len > data.len() || data[4] != VERSION {
            break;
        }
        out.extend(event(&data[..len]));
        data = &data[len..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, name: &str) -> Vec<u8> {
        let mut body = vec![7u8; 8];
        body.extend(4u32.to_ne_bytes());
        body.extend(1i32.to_ne_bytes());
        body.extend([1, 2, 3, 4]);
        body.extend(name.as_bytes());
        body.push(0);
        while !(body.len() + 4).is_multiple_of(4) {
            body.push(0);
        }
        let mut out = vec![kind, 0];
        out.extend((body.len() as u16 + 4).to_ne_bytes());
        out.extend(body);
        out
    }

    fn message(mask: u64, pid: i32, records: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = records.concat();
        let mut out = ((METADATA_LEN + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend([VERSION, 0]);
        out.extend((METADATA_LEN as u16).to_ne_bytes());
        out.extend(mask.to_ne_bytes());
        out.extend((-1i32).to_ne_bytes());
        out.extend(pid.to_ne_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn rename_and_delete_in_one_read() {
        let mut data = message(
            RENAME,
            42,
            &[
                record(INFO_OLD_DFID_NAME, "a.docx"),
                record(INFO_NEW_DFID_NAME, "a.docx.locked"),
            ],
        );
        data.extend(message(DELETE, 43, &[record(INFO_DFID_NAME, "b")]));
        let events = parse(&data);
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].mask, events[0].pid), (RENAME, 42));
        let to = events[0].to.as_ref().unwrap();
        assert_eq!(to.name, b"a.docx.locked");
        assert_eq!(
            (to.handle.as_slice(), to.handle_type),
            (&[1, 2, 3, 4][..], 1)
        );
        assert_eq!(events[0].from.as_ref().unwrap().name, b"a.docx");
        assert_eq!(events[1].from.as_ref().unwrap().name, b"b");
        assert!(events[1].to.is_none());
    }

    #[test]
    fn truncated_or_hostile_input_never_panics() {
        let data = message(DELETE, 1, &[record(INFO_DFID_NAME, "name")]);
        for end in 0..data.len() {
            assert!(parse(&data[..end]).is_empty());
        }
        for i in 0..data.len() {
            for value in [0u8, 1, 0x7f, 0xff] {
                let mut bad = data.clone();
                bad[i] = value;
                parse(&bad);
            }
        }
    }
}
