// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The package headers of a Berkeley DB `Packages` file (ADR-0038).
//!
//! RHEL 8, its rebuilds and Amazon Linux 2 keep the rpm database as a Berkeley
//! DB hash file. rpm stores one header per record; headers are large, so each
//! lives in a chain of overflow pages that a hash page points to. Only that is
//! read: no buckets are walked and no key is looked up. The file comes out of a
//! container image, so every page number, offset and length is checked.

/// The magic number of a hash database, in the byte order of its writer.
const HASH_MAGIC: u32 = 0x0006_1561;
/// Page types.
const HASH_UNSORTED: u8 = 2;
const OVERFLOW: u8 = 7;
const HASH_META: u8 = 8;
const HASH: u8 = 13;
/// Item types on a hash page.
const INLINE: u8 = 1;
const OFF_PAGE: u8 = 3;
/// Bytes before the index of a page, when the database has no checksums.
const PAGE_HEADER: usize = 26;
/// The smallest header: two counts. Shorter records are rpm's own counter.
const MIN_HEADER: usize = 8;

/// Why the file could not be read.
type Bad = &'static str;

const CUT: Bad = "it is cut short or points outside itself";

struct Db<'a> {
    data: &'a [u8],
    page_size: usize,
    big_endian: bool,
}

impl<'a> Db<'a> {
    fn u16(&self, bytes: &[u8], at: usize) -> Result<usize, Bad> {
        let raw: [u8; 2] = bytes
            .get(at..at.saturating_add(2))
            .and_then(|s| s.try_into().ok())
            .ok_or(CUT)?;
        Ok(usize::from(if self.big_endian {
            u16::from_be_bytes(raw)
        } else {
            u16::from_le_bytes(raw)
        }))
    }

    fn u32(&self, bytes: &[u8], at: usize) -> Result<usize, Bad> {
        let raw: [u8; 4] = bytes
            .get(at..at.saturating_add(4))
            .and_then(|s| s.try_into().ok())
            .ok_or(CUT)?;
        usize::try_from(if self.big_endian {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        })
        .map_err(|_| CUT)
    }

    fn page(&self, number: usize) -> Result<&'a [u8], Bad> {
        let start = number.checked_mul(self.page_size).ok_or(CUT)?;
        self.data
            .get(start..start.checked_add(self.page_size).ok_or(CUT)?)
            .ok_or(CUT)
    }

    /// The `length` bytes of the overflow chain that starts at page `number`.
    fn chain(&self, mut number: usize, length: usize) -> Result<Vec<u8>, Bad> {
        let mut out = Vec::with_capacity(length);
        while out.len() < length {
            let page = self.page(number)?;
            if page.get(25) != Some(&OVERFLOW) {
                return Err("a record points at a page that holds no data");
            }
            let used = self.u16(page, 22)?;
            // Each page adds something, so a chain that loops still ends.
            if used == 0 || used > length - out.len() {
                return Err("a record's length does not match its pages");
            }
            out.extend_from_slice(page.get(PAGE_HEADER..PAGE_HEADER + used).ok_or(CUT)?);
            number = self.u32(page, 16)?;
        }
        Ok(out)
    }
}

fn open(data: &[u8]) -> Result<Db<'_>, Bad> {
    let magic: [u8; 4] = data
        .get(12..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(CUT)?;
    let big_endian = match (u32::from_le_bytes(magic), u32::from_be_bytes(magic)) {
        (HASH_MAGIC, _) => false,
        (_, HASH_MAGIC) => true,
        _ => return Err("it is not a Berkeley DB hash database"),
    };
    let mut db = Db {
        data,
        page_size: 0,
        big_endian,
    };
    db.page_size = db.u32(data, 20)?;
    if !(512..=65536).contains(&db.page_size) || !db.page_size.is_power_of_two() {
        return Err("its page size is not one Berkeley DB writes");
    }
    // Byte 24 names the cipher and bit 0 of byte 26 turns on page checksums,
    // which move the index; rpm uses neither.
    if data.get(24) != Some(&0) || data.get(25) != Some(&HASH_META) {
        return Err("it is encrypted or not a hash database");
    }
    if data.get(26).is_none_or(|flags| flags & 1 != 0) {
        return Err("it has page checksums");
    }
    Ok(db)
}

/// Calls `each` with every header of the database held in `data`.
///
/// # Errors
///
/// Fails on anything that is not a whole, plain Berkeley DB hash database, or
/// with the error of `each`.
pub(crate) fn headers<E: From<Bad>>(
    data: &[u8],
    mut each: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let db = open(data)?;
    let last = db.u32(data, 32)?;
    // Real records never share a page, so all of them together are no larger
    // than the file.
    let mut budget = data.len();
    for number in 1..=last {
        let page = db.page(number)?;
        if !matches!(page.get(25), Some(&HASH | &HASH_UNSORTED)) {
            continue;
        }
        let entries = db.u16(page, 20)?;
        // Keys and values alternate; the values are the odd ones.
        for index in (1..entries).step_by(2) {
            let at = db.u16(page, PAGE_HEADER + index * 2)?;
            match page.get(at) {
                Some(&OFF_PAGE) => {
                    let first = db.u32(page, at + 4)?;
                    let length = db.u32(page, at + 8)?;
                    budget = budget
                        .checked_sub(length)
                        .ok_or("its records are larger than the file")?;
                    each(&db.chain(first, length)?)?;
                }
                Some(&INLINE) => {
                    // Items fill the page from its end, so an item stops where
                    // the one before it starts.
                    let end = db.u16(page, PAGE_HEADER + (index - 1) * 2)?;
                    let record = page.get(at + 1..end).ok_or(CUT)?;
                    if record.len() >= MIN_HEADER {
                        each(record)?;
                    }
                }
                _ => return Err("a record is of a kind rpm does not write".into()),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const PAGE: usize = 512;

    fn put16(page: &mut [u8], at: usize, value: usize, big: bool) {
        let value = u16::try_from(value).unwrap();
        let raw = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        page[at..at + 2].copy_from_slice(&raw);
    }

    fn put32(page: &mut [u8], at: usize, value: usize, big: bool) {
        let value = u32::try_from(value).unwrap();
        let raw = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        page[at..at + 4].copy_from_slice(&raw);
    }

    /// A database as rpm lays one out: the counter inline, then one overflow
    /// chain for each record.
    pub(crate) fn database(records: &[Vec<u8>], big: bool) -> Vec<u8> {
        let mut meta = vec![0; PAGE];
        let mut hash = vec![0; PAGE];
        let mut overflow = Vec::new();
        put32(&mut meta, 12, HASH_MAGIC as usize, big);
        put32(&mut meta, 20, PAGE, big);
        meta[25] = HASH_META;
        hash[25] = HASH;
        let mut top = PAGE;
        let mut slot = 0;
        let mut item = |hash: &mut Vec<u8>, bytes: &[u8]| {
            top -= bytes.len();
            hash[top..top + bytes.len()].copy_from_slice(bytes);
            put16(hash, PAGE_HEADER + slot * 2, top, big);
            slot += 1;
        };
        item(&mut hash, &[INLINE, 0, 0, 0, 0]);
        item(&mut hash, &[INLINE, 9, 0, 0, 0]);
        let mut next_page = 2;
        for record in records {
            item(&mut hash, &[INLINE, 1, 0, 0, 0]);
            let mut pointer = vec![0; 12];
            pointer[0] = OFF_PAGE;
            put32(&mut pointer, 4, next_page, big);
            put32(&mut pointer, 8, record.len(), big);
            item(&mut hash, &pointer);
            let chunks: Vec<&[u8]> = record.chunks(PAGE - PAGE_HEADER).collect();
            for (n, chunk) in chunks.iter().enumerate() {
                let mut page = vec![0; PAGE];
                page[25] = OVERFLOW;
                next_page += 1;
                let next = if n + 1 < chunks.len() { next_page } else { 0 };
                put32(&mut page, 16, next, big);
                put16(&mut page, 22, chunk.len(), big);
                page[PAGE_HEADER..PAGE_HEADER + chunk.len()].copy_from_slice(chunk);
                overflow.extend(page);
            }
        }
        put16(&mut hash, 20, slot, big);
        put32(&mut meta, 32, next_page - 1, big);
        [meta, hash, overflow].concat()
    }

    fn read(data: &[u8]) -> Result<Vec<Vec<u8>>, Bad> {
        let mut out = Vec::new();
        headers::<Bad>(data, |record| {
            out.push(record.to_vec());
            Ok(())
        })?;
        Ok(out)
    }

    #[test]
    fn records_are_read_in_either_byte_order_across_pages() {
        let records = vec![
            vec![7; 40],
            (0..2000_u16).map(|n| n.to_le_bytes()[0]).collect(),
        ];
        for big in [false, true] {
            assert_eq!(read(&database(&records, big)).unwrap(), records);
        }
    }

    #[test]
    fn a_damaged_database_is_refused_not_followed() {
        let good = database(&[vec![7; 2000]], false);
        // Cut anywhere, it fails; it never panics or reads a part as the whole.
        for cut in (0..good.len()).step_by(37) {
            assert!(read(good.get(..cut).unwrap_or_default()).is_err(), "{cut}");
        }
        // A chain that points back at itself overruns the record's length.
        let mut looped = good.clone();
        put32(&mut looped, 2 * PAGE + 16, 2, false);
        assert!(read(&looped).is_err());
        // A page that adds nothing would loop for ever.
        let mut empty = looped.clone();
        put16(&mut empty, 2 * PAGE + 22, 0, false);
        assert!(read(&empty).is_err());
        // Page checksums move the index.
        let mut summed = good.clone();
        summed[26] = 1;
        assert!(read(&summed).is_err());
        // Another kind of file.
        assert!(read(b"SQLite format 3\0 and some more bytes").is_err());
    }

    #[test]
    fn records_that_share_pages_stop_at_the_file_size() {
        let mut data = database(&[vec![7; 400], vec![8; 400]], false);
        // Both records claim more than the whole file holds together.
        let top = data.len();
        let at = PAGE + PAGE_HEADER + 3 * 2;
        let item = PAGE + usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
        put32(&mut data, item + 8, top + 1, false);
        assert!(read(&data).is_err());
    }

    #[test]
    fn any_changed_byte_is_survived() {
        let good = database(&[vec![7; 700], vec![8; 30]], false);
        for at in 0..good.len() {
            for value in [0, 1, 3, 7, 0xff] {
                let mut data = good.clone();
                data[at] = value;
                let _ = read(&data);
            }
        }
    }
}
