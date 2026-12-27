// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The installed packages of an rpm database, read without `rpm`.
//!
//! Both forms keep one header per package, in rpm's binary form: a row of
//! `rpmdb.sqlite` on Fedora 36 and later, RHEL 9 and later and their rebuilds
//! (ADR-0037), and a record of the Berkeley DB `Packages` file on RHEL 8 and
//! its rebuilds (ADR-0038). Only seven tags are read from it. The file comes
//! out of a container image, so every length and offset in it is checked and
//! nothing in it is trusted.

use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

const NAME: u32 = 1000;
const VERSION: u32 = 1001;
const RELEASE: u32 = 1002;
const EPOCH: u32 = 1003;
const ARCH: u32 = 1022;
const SOURCERPM: u32 = 1044;
const MODULARITYLABEL: u32 = 5096;

const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;

/// Most index entries one header may declare; the real ones have under 200.
const MAX_ENTRIES: usize = 100_000;
/// Largest header accepted; the real ones are under 4 MB.
const MAX_HEADER: usize = 64 * 1024 * 1024;
/// Most packages read.
const MAX_PACKAGES: usize = 200_000;

/// Why the database could not be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RpmDbError {
    /// SQLite refused the file.
    #[error("{0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A header is not in the form rpm writes.
    #[error("a package header is malformed: {0}")]
    Header(&'static str),
    /// The database has more packages than any image has.
    #[error("the database lists too many packages")]
    TooMany,
    /// The Berkeley DB file is not in the form rpm writes.
    #[error("the Berkeley DB database is not readable: {0}")]
    Bdb(&'static str),
    /// The file cannot be opened.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl From<&'static str> for RpmDbError {
    fn from(why: &'static str) -> Self {
        Self::Bdb(why)
    }
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

/// The tags of one header blob, as the text of a `rpm -qa --qf` line:
/// epoch, name, version, release, arch, source rpm and module label, tab
/// separated, with `(none)` for a tag the package lacks.
fn line_of(blob: &[u8]) -> Result<String, RpmDbError> {
    const BAD: RpmDbError = RpmDbError::Header("it is cut short or points outside itself");
    if blob.len() > MAX_HEADER {
        return Err(RpmDbError::Header("it is too large"));
    }
    let entries = usize::try_from(be32(blob, 0).ok_or(BAD)?).map_err(|_| BAD)?;
    let store_len = usize::try_from(be32(blob, 4).ok_or(BAD)?).map_err(|_| BAD)?;
    if entries > MAX_ENTRIES {
        return Err(RpmDbError::Header("it declares too many entries"));
    }
    let store_start = entries
        .checked_mul(16)
        .and_then(|n| n.checked_add(8))
        .ok_or(BAD)?;
    let store = blob
        .get(store_start..store_start.checked_add(store_len).ok_or(BAD)?)
        .ok_or(BAD)?;
    let mut found: [Option<String>; 7] = Default::default();
    for i in 0..entries {
        let at = 8 + i * 16;
        let (tag, kind, offset) = (
            be32(blob, at).ok_or(BAD)?,
            be32(blob, at + 4).ok_or(BAD)?,
            usize::try_from(be32(blob, at + 8).ok_or(BAD)?).map_err(|_| BAD)?,
        );
        let slot = match tag {
            EPOCH => 0,
            NAME => 1,
            VERSION => 2,
            RELEASE => 3,
            ARCH => 4,
            SOURCERPM => 5,
            MODULARITYLABEL => 6,
            _ => continue,
        };
        let value = match kind {
            TYPE_INT32 if tag == EPOCH => be32(store, offset).ok_or(BAD)?.to_string(),
            TYPE_STRING if tag != EPOCH => {
                let rest = store.get(offset..).ok_or(BAD)?;
                let end = rest.iter().position(|b| *b == 0).ok_or(BAD)?;
                let text = std::str::from_utf8(rest.get(..end).ok_or(BAD)?)
                    .map_err(|_| RpmDbError::Header("a tag is not UTF-8"))?;
                // A tab or a newline would end the field of the line.
                if text.chars().any(char::is_control) {
                    return Err(RpmDbError::Header("a tag holds a control character"));
                }
                text.to_owned()
            }
            _ => return Err(RpmDbError::Header("a tag has an unexpected type")),
        };
        if let Some(place) = found.get_mut(slot) {
            *place = Some(value);
        }
    }
    if found.get(1).is_none_or(Option::is_none) {
        return Err(RpmDbError::Header("it has no name"));
    }
    Ok(found
        .iter()
        .map(|v| v.as_deref().unwrap_or("(none)"))
        .collect::<Vec<_>>()
        .join("\t"))
}

/// Every package of the database at `path`, one `rpm -qa` line each, in the
/// order of the table.
///
/// # Errors
///
/// Fails when the file is not a readable database or a header is malformed;
/// the caller then asks the host's `rpm` instead.
pub(crate) fn list(path: &Path) -> Result<String, RpmDbError> {
    // `immutable` keeps SQLite from creating a journal next to the file.
    let uri = format!(
        "file:{}?immutable=1",
        path.to_str()
            .unwrap_or_default()
            .replace('%', "%25")
            .replace('?', "%3f")
            .replace('#', "%23")
    );
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let mut statement = conn.prepare("SELECT blob FROM Packages ORDER BY hnum")?;
    let mut rows = statement.query([])?;
    let mut out = String::new();
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        count += 1;
        if count > MAX_PACKAGES {
            return Err(RpmDbError::TooMany);
        }
        let blob: Vec<u8> = row.get(0)?;
        out.push_str(&line_of(&blob)?);
        out.push('\n');
    }
    Ok(out)
}

/// Largest Berkeley DB file read; the export already bounds each file.
const MAX_BDB: u64 = 512 * 1024 * 1024;

/// Every package of the Berkeley DB `Packages` file at `path`, one `rpm -qa`
/// line each.
///
/// # Errors
///
/// As [`list`].
pub(crate) fn list_bdb(path: &Path) -> Result<String, RpmDbError> {
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BDB + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BDB {
        return Err(RpmDbError::Bdb("it is too large"));
    }
    let mut out = String::new();
    let mut count = 0usize;
    crate::bdb::headers(&data, |blob| {
        count += 1;
        if count > MAX_PACKAGES {
            return Err(RpmDbError::TooMany);
        }
        out.push_str(&line_of(blob)?);
        out.push('\n');
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A header with the given `(tag, value)` strings and an epoch.
    fn header(epoch: Option<u32>, strings: &[(u32, &str)]) -> Vec<u8> {
        let mut index = Vec::new();
        let mut store = Vec::new();
        for (tag, value) in strings {
            index.extend([*tag, TYPE_STRING, u32::try_from(store.len()).unwrap(), 1]);
            store.extend(value.as_bytes());
            store.push(0);
        }
        if let Some(epoch) = epoch {
            while store.len() % 4 != 0 {
                store.push(0);
            }
            index.extend([EPOCH, TYPE_INT32, u32::try_from(store.len()).unwrap(), 1]);
            store.extend(epoch.to_be_bytes());
        }
        let mut blob = Vec::new();
        blob.extend(u32::try_from(index.len() / 4).unwrap().to_be_bytes());
        blob.extend(u32::try_from(store.len()).unwrap().to_be_bytes());
        for word in index {
            blob.extend(word.to_be_bytes());
        }
        blob.extend(store);
        blob
    }

    #[test]
    fn a_header_becomes_the_line_rpm_prints() {
        let blob = header(
            Some(1),
            &[
                (NAME, "nginx"),
                (VERSION, "1.22.1"),
                (RELEASE, "3.module+el9.4.0+50+cccc"),
                (ARCH, "x86_64"),
                (SOURCERPM, "nginx-1.22.1-3.module+el9.4.0+50+cccc.src.rpm"),
                (MODULARITYLABEL, "nginx:1.22:9040020240101000000:cccc"),
            ],
        );
        assert_eq!(
            line_of(&blob).unwrap(),
            "1\tnginx\t1.22.1\t3.module+el9.4.0+50+cccc\tx86_64\tnginx-1.22.1-3.module+el9.4.0+50+cccc.src.rpm\tnginx:1.22:9040020240101000000:cccc"
        );
    }

    #[test]
    fn a_tag_the_package_lacks_reads_none() {
        let blob = header(
            None,
            &[
                (NAME, "bash"),
                (VERSION, "5.1"),
                (RELEASE, "1.el9"),
                (ARCH, "x86_64"),
            ],
        );
        assert_eq!(
            line_of(&blob).unwrap(),
            "(none)\tbash\t5.1\t1.el9\tx86_64\t(none)\t(none)"
        );
    }

    #[test]
    fn a_hostile_header_is_refused_not_followed() {
        let good = header(
            Some(0),
            &[(NAME, "a"), (VERSION, "1"), (RELEASE, "1"), (ARCH, "x")],
        );
        // Every cut of a good header fails or reads, never panics.
        for cut in 0..good.len() {
            let _ = line_of(good.get(..cut).unwrap_or_default());
        }
        // An offset beyond the store.
        let mut far = good.clone();
        far[8 + 8..8 + 12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(line_of(&far).is_err());
        // More entries than bytes.
        let mut many = good.clone();
        many[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(line_of(&many).is_err());
        // A tab inside a tag would split the line.
        let tab = header(None, &[(NAME, "a\tb"), (VERSION, "1")]);
        assert!(line_of(&tab).is_err());
        // No name.
        assert!(line_of(&header(None, &[(VERSION, "1")])).is_err());
    }

    #[test]
    fn the_rows_of_a_database_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rpmdb.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
                .unwrap();
            for (n, name) in [(2, "zlib"), (1, "bash")] {
                let blob = header(
                    None,
                    &[(NAME, name), (VERSION, "1"), (RELEASE, "1"), (ARCH, "x")],
                );
                conn.execute(
                    "INSERT INTO Packages VALUES (?1, ?2)",
                    rusqlite::params![n, blob],
                )
                .unwrap();
            }
        }
        let text = list(&path).unwrap();
        assert_eq!(
            text,
            "(none)\tbash\t1\t1\tx\t(none)\t(none)\n(none)\tzlib\t1\t1\tx\t(none)\t(none)\n"
        );
        assert!(list(&dir.path().join("missing.sqlite")).is_err());
        assert!(!dir.path().join("rpmdb.sqlite-journal").exists());
    }

    #[test]
    fn the_records_of_a_berkeley_database_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Packages");
        let blob = header(
            Some(2),
            &[
                (NAME, "bash"),
                (VERSION, "4.4"),
                (RELEASE, "1.el8"),
                (ARCH, "x"),
            ],
        );
        std::fs::write(&path, crate::bdb::tests::database(&[blob], false)).unwrap();
        assert_eq!(
            list_bdb(&path).unwrap(),
            "2\tbash\t4.4\t1.el8\tx\t(none)\t(none)\n"
        );
        assert!(list_bdb(&dir.path().join("missing")).is_err());
        std::fs::write(&path, b"not a database at all, long enough to read").unwrap();
        assert!(list_bdb(&path).is_err());
    }
}
