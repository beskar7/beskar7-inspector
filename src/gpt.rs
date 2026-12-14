//! Edit the GPT of the target disk for the `Generic` layout (contract v5 §9.5):
//! move the backup header to the end of the disk, add the `CIDATA` partition at
//! the end, and remove it again on a failed deploy.
//!
//! A whole-disk image is usually smaller than the disk it is written to, so its
//! backup GPT sits where the image ended and its last usable LBA stops there too.
//! [`GptTable::relocate_backup`] does what `sgdisk -e` does: the backup entries
//! and header move to the end of the disk, the last usable LBA follows, and the
//! protective MBR is stretched to the new size. [`GptTable::add_partition`] then
//! places a partition that ends at the last usable LBA and starts on an alignment
//! boundary, which leaves the space between the image and the partition free for
//! cloud-init's `growpart`.
//!
//! An MBR image is handled by [`crate::mbr`]; [`crate::partition_table`] picks
//! between the two.
//!
//! Everything here works over any `Read + Write + Seek`, so it is unit-tested
//! against in-memory disks. Opening the device and checking its identity is the
//! caller's job ([`crate::config_drive`]).
//!
//! ## Secret hygiene (§9)
//! Partition tables are not secret. [`GptError`] carries no device contents.

use std::io::{Read, Seek, SeekFrom, Write};

/// The GPT header signature at offset 0 of LBA 1.
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// The smallest header size the UEFI spec allows (and the usual one).
const MIN_HEADER_SIZE: u32 = 92;
/// Upper bound on the entry count, so a corrupt header cannot request a huge read.
const MAX_ENTRIES: u32 = 1024;
/// Smallest and largest accepted entry size (the standard size is 128).
const ENTRY_SIZE_RANGE: std::ops::RangeInclusive<u32> = 128..=1024;
/// Byte length of the partition name field in an entry (36 UTF-16LE code units).
const ENTRY_NAME_LEN: usize = 72;

// Header field offsets (UEFI spec §5.3.2).
const HDR_SIZE: usize = 12;
const HDR_CRC: usize = 16;
const HDR_MY_LBA: usize = 24;
const HDR_ALTERNATE_LBA: usize = 32;
const HDR_FIRST_USABLE: usize = 40;
const HDR_LAST_USABLE: usize = 48;
const HDR_ENTRIES_LBA: usize = 72;
const HDR_ENTRY_COUNT: usize = 80;
const HDR_ENTRY_SIZE: usize = 84;
const HDR_ENTRIES_CRC: usize = 88;

// Entry field offsets.
const ENT_TYPE: usize = 0;
const ENT_UNIQUE: usize = 16;
const ENT_FIRST: usize = 32;
const ENT_LAST: usize = 40;
const ENT_NAME: usize = 56;

// Protective MBR (LBA 0): the first partition record and its fields.
const MBR_FIRST_RECORD: usize = 446;
const MBR_TYPE: usize = MBR_FIRST_RECORD + 4;
const MBR_SIZE_LBA: usize = MBR_FIRST_RECORD + 12;
const MBR_PROTECTIVE_TYPE: u8 = 0xEE;

/// Why the GPT could not be read or changed. Carries no device contents.
#[derive(Debug, thiserror::Error)]
pub enum GptError {
    /// Reading or writing the disk failed.
    #[error("GPT I/O")]
    Io(#[from] std::io::Error),
    /// The image has no GPT (no `EFI PART` signature at LBA 1).
    #[error("the image has no GPT")]
    NoGpt,
    /// The header or entry table fails its checks (bounds or CRC).
    #[error("the image has a malformed GPT")]
    BadGpt,
    /// The image is larger than the disk, which the write already refuses.
    #[error("the image's GPT extends past the end of the disk")]
    ImageLargerThanDisk,
    /// There is not enough free space after the image's last partition.
    #[error("no free space at the end of the disk for the config drive")]
    NoSpace,
    /// Every entry of the table is in use.
    #[error("the GPT has no free entry for the config drive")]
    NoFreeEntry,
}

/// What [`GptTable::add_partition`] creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewPartition {
    /// The partition type GUID, as stored on disk (mixed-endian).
    pub type_guid: [u8; 16],
    /// The partition's unique GUID, as stored on disk.
    pub unique_guid: [u8; 16],
    /// The partition name, ASCII.
    pub name: &'static str,
    /// The smallest size, in bytes.
    pub min_bytes: u64,
    /// The alignment of the first LBA, in bytes.
    pub align_bytes: u64,
}

/// A partition [`GptTable::add_partition`] placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The 1-based entry number, the kernel's `partition` number.
    pub number: u32,
    /// First LBA.
    pub first_lba: u64,
    /// Last LBA, inclusive.
    pub last_lba: u64,
}

/// A disk's GPT as read from its primary header and entry table.
#[derive(Clone, Debug)]
pub struct GptTable {
    block_size: u64,
    disk_lbas: u64,
    mbr: Vec<u8>,
    header: Vec<u8>,
    entries: Vec<u8>,
    /// Where the backup header was when the table was read.
    original_alternate: u64,
}

impl GptTable {
    /// Read the protective MBR, the primary header and the entry table of `dev`,
    /// a disk of `disk_bytes` with `block_size`-byte logical blocks, checking both CRCs.
    pub fn read<D: Read + Seek>(
        dev: &mut D,
        block_size: u64,
        disk_bytes: u64,
    ) -> Result<Self, GptError> {
        let mut mbr = vec![0u8; block_size as usize];
        dev.seek(SeekFrom::Start(0))?;
        dev.read_exact(&mut mbr)?;
        let mut lba1 = vec![0u8; block_size as usize];
        dev.read_exact(&mut lba1)?;
        if &lba1[..8] != GPT_SIGNATURE {
            return Err(GptError::NoGpt);
        }
        let header_size = u32_at(&lba1, HDR_SIZE);
        if header_size < MIN_HEADER_SIZE || u64::from(header_size) > block_size {
            return Err(GptError::BadGpt);
        }
        let header = lba1[..header_size as usize].to_vec();
        if header_crc(&header) != u32_at(&header, HDR_CRC) || u64_at(&header, HDR_MY_LBA) != 1 {
            return Err(GptError::BadGpt);
        }

        let count = u32_at(&header, HDR_ENTRY_COUNT);
        let entry_size = u32_at(&header, HDR_ENTRY_SIZE);
        let entries_lba = u64_at(&header, HDR_ENTRIES_LBA);
        if count == 0
            || count > MAX_ENTRIES
            || !ENTRY_SIZE_RANGE.contains(&entry_size)
            || entry_size % 8 != 0
            || entries_lba < 2
        {
            return Err(GptError::BadGpt);
        }
        let mut entries = vec![0u8; count as usize * entry_size as usize];
        dev.seek(SeekFrom::Start(
            entries_lba
                .checked_mul(block_size)
                .ok_or(GptError::BadGpt)?,
        ))?;
        dev.read_exact(&mut entries)?;
        if crc32(&entries) != u32_at(&header, HDR_ENTRIES_CRC) {
            return Err(GptError::BadGpt);
        }

        let disk_lbas = disk_bytes / block_size;
        let original_alternate = u64_at(&header, HDR_ALTERNATE_LBA);
        if original_alternate >= disk_lbas {
            return Err(GptError::ImageLargerThanDisk);
        }
        let table = GptTable {
            block_size,
            disk_lbas,
            mbr,
            header,
            entries,
            original_alternate,
        };
        if !table.is_consistent() {
            return Err(GptError::BadGpt);
        }
        Ok(table)
    }

    /// Whether the header's regions are ordered and every used entry lies in the usable
    /// range, so a CRC-valid but malformed image cannot steer [`write`](Self::write)
    /// onto the MBR, a header, the entry array, or the config drive.
    fn is_consistent(&self) -> bool {
        let first_usable = u64_at(&self.header, HDR_FIRST_USABLE);
        let last_usable = u64_at(&self.header, HDR_LAST_USABLE);
        let Some(entries_end) =
            u64_at(&self.header, HDR_ENTRIES_LBA).checked_add(self.entries_lbas())
        else {
            return false;
        };
        let regions_ordered = entries_end <= first_usable
            && first_usable <= last_usable
            && last_usable < self.original_alternate;
        regions_ordered
            && self.used_entries().all(|e| {
                let (first, last) = (u64_at(e, ENT_FIRST), u64_at(e, ENT_LAST));
                first_usable <= first && first <= last && last <= last_usable
            })
    }

    /// The entries whose type GUID is not zero.
    fn used_entries(&self) -> impl Iterator<Item = &[u8]> {
        self.entries
            .chunks_exact(self.entry_size())
            .filter(|e| e[ENT_TYPE..ENT_TYPE + 16] != [0u8; 16])
    }

    fn entry_size(&self) -> usize {
        u32_at(&self.header, HDR_ENTRY_SIZE) as usize
    }

    fn entries_lbas(&self) -> u64 {
        (self.entries.len() as u64).div_ceil(self.block_size)
    }

    fn last_lba(&self) -> u64 {
        self.disk_lbas - 1
    }

    fn backup_entries_lba(&self) -> u64 {
        self.last_lba() - self.entries_lbas()
    }

    /// The last LBA any used entry occupies, or 0 without one.
    fn last_used_lba(&self) -> u64 {
        self.used_entries()
            .map(|e| u64_at(e, ENT_LAST))
            .max()
            .unwrap_or(0)
    }

    /// Whether `lba` lies inside a used entry.
    fn in_use(&self, lba: u64) -> bool {
        self.used_entries()
            .any(|e| (u64_at(e, ENT_FIRST)..=u64_at(e, ENT_LAST)).contains(&lba))
    }

    /// Point the table at a backup at the end of the disk and extend the last
    /// usable LBA to just before it, as `sgdisk -e` does.
    pub fn relocate_backup(&mut self) -> Result<(), GptError> {
        let last_usable = self
            .backup_entries_lba()
            .checked_sub(1)
            .ok_or(GptError::BadGpt)?;
        if last_usable < self.last_used_lba() {
            return Err(GptError::ImageLargerThanDisk);
        }
        let last_lba = self.last_lba();
        put_u64(&mut self.header, HDR_ALTERNATE_LBA, last_lba);
        put_u64(&mut self.header, HDR_LAST_USABLE, last_usable);
        Ok(())
    }

    /// Add `part` in the first free entry, ending at the last usable LBA and
    /// starting at the highest `align_bytes` boundary that leaves it at least
    /// `min_bytes`.
    pub fn add_partition(&mut self, part: &NewPartition) -> Result<Placed, GptError> {
        let bs = self.block_size;
        let last_usable = u64_at(&self.header, HDR_LAST_USABLE);
        let first_usable = u64_at(&self.header, HDR_FIRST_USABLE);
        let min_lbas = part.min_bytes.div_ceil(bs);
        let align = (part.align_bytes / bs).max(1);
        let latest_start = (last_usable + 1)
            .checked_sub(min_lbas)
            .ok_or(GptError::NoSpace)?;
        let first_lba = latest_start - latest_start % align;
        if first_lba <= self.last_used_lba() || first_lba < first_usable {
            return Err(GptError::NoSpace);
        }

        let size = self.entry_size();
        let (index, entry) = self
            .entries
            .chunks_exact_mut(size)
            .enumerate()
            .find(|(_, e)| e[ENT_TYPE..ENT_TYPE + 16] == [0u8; 16])
            .ok_or(GptError::NoFreeEntry)?;
        entry.fill(0);
        entry[ENT_TYPE..ENT_TYPE + 16].copy_from_slice(&part.type_guid);
        entry[ENT_UNIQUE..ENT_UNIQUE + 16].copy_from_slice(&part.unique_guid);
        put_u64(entry, ENT_FIRST, first_lba);
        put_u64(entry, ENT_LAST, last_usable);
        for (i, unit) in part
            .name
            .encode_utf16()
            .take(ENTRY_NAME_LEN / 2)
            .enumerate()
        {
            entry[ENT_NAME + 2 * i..ENT_NAME + 2 * i + 2].copy_from_slice(&unit.to_le_bytes());
        }
        Ok(Placed {
            number: index as u32 + 1,
            first_lba,
            last_lba: last_usable,
        })
    }

    /// Clear entry `number` (1-based). A number outside the table is a no-op.
    pub fn remove_partition(&mut self, number: u32) {
        let size = self.entry_size();
        if let Some(entry) = self
            .entries
            .chunks_exact_mut(size)
            .nth(number.saturating_sub(1) as usize)
        {
            entry.fill(0);
        }
    }

    /// Write the entry tables, both headers and the protective MBR to `dev`, with
    /// fresh CRCs. A backup header moved by [`relocate_backup`](Self::relocate_backup)
    /// has its old copy zeroed when it lies in free space, before the new backup is
    /// written, so the zeroing never lands on the new backup array.
    pub fn write<D: Write + Seek>(&self, dev: &mut D) -> Result<(), GptError> {
        let bs = self.block_size;
        let entries_crc = crc32(&self.entries);
        let alternate = u64_at(&self.header, HDR_ALTERNATE_LBA);

        let mut primary = self.header.clone();
        put_u32(&mut primary, HDR_ENTRIES_CRC, entries_crc);
        seal(&mut primary);

        let mut backup = self.header.clone();
        put_u64(&mut backup, HDR_MY_LBA, alternate);
        put_u64(&mut backup, HDR_ALTERNATE_LBA, 1);
        put_u64(
            &mut backup,
            HDR_ENTRIES_LBA,
            alternate - self.entries_lbas(),
        );
        put_u32(&mut backup, HDR_ENTRIES_CRC, entries_crc);
        seal(&mut backup);

        let mut mbr = self.mbr.clone();
        if mbr[MBR_TYPE] == MBR_PROTECTIVE_TYPE {
            let size = (self.disk_lbas - 1).min(u64::from(u32::MAX)) as u32;
            put_u32(&mut mbr, MBR_SIZE_LBA, size);
        }

        if self.original_alternate != alternate && !self.in_use(self.original_alternate) {
            write_at(dev, self.original_alternate * bs, &vec![0u8; bs as usize])?;
        }
        write_at(dev, (alternate - self.entries_lbas()) * bs, &self.entries)?;
        write_at(dev, alternate * bs, &padded(&backup, bs))?;
        write_at(
            dev,
            u64_at(&self.header, HDR_ENTRIES_LBA) * bs,
            &self.entries,
        )?;
        write_at(dev, bs, &padded(&primary, bs))?;
        write_at(dev, 0, &mbr)?;
        dev.flush()?;
        Ok(())
    }

    /// The logical block size the table was read with.
    pub fn block_size(&self) -> u64 {
        self.block_size
    }
}

/// Zero `[first_lba, last_lba]` of `dev` in 1 MiB writes.
pub fn zero_range<D: Write + Seek>(
    dev: &mut D,
    block_size: u64,
    first_lba: u64,
    last_lba: u64,
) -> std::io::Result<()> {
    const CHUNK: u64 = 1 << 20;
    let zeros = vec![0u8; CHUNK as usize];
    let mut pos = first_lba * block_size;
    let end = (last_lba + 1) * block_size;
    dev.seek(SeekFrom::Start(pos))?;
    while pos < end {
        let n = (end - pos).min(CHUNK) as usize;
        dev.write_all(&zeros[..n])?;
        pos += n as u64;
    }
    dev.flush()
}

/// Set the header CRC over the header with the CRC field zeroed.
fn seal(header: &mut [u8]) {
    put_u32(header, HDR_CRC, 0);
    let crc = crc32(header);
    put_u32(header, HDR_CRC, crc);
}

/// The CRC a header should carry: computed with its CRC field zeroed.
fn header_crc(header: &[u8]) -> u32 {
    let mut copy = header.to_vec();
    put_u32(&mut copy, HDR_CRC, 0);
    crc32(&copy)
}

/// `header` padded with zeros to one block.
fn padded(header: &[u8], block_size: u64) -> Vec<u8> {
    let mut block = vec![0u8; block_size as usize];
    block[..header.len()].copy_from_slice(header);
    block
}

fn write_at<D: Write + Seek>(dev: &mut D, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
    dev.seek(SeekFrom::Start(offset))?;
    dev.write_all(bytes)
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// CRC-32/ISO-HDLC (the one GPT uses), bitwise over a table built at compile time.
fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0u32, |c, &b| {
        TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    const MIB: u64 = 1 << 20;
    /// A Linux filesystem data type GUID, as stored on disk.
    const LINUX_FS: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];

    /// An image of `image_bytes` with a GPT of 128 entries and `parts` as
    /// `(first, last)` LBAs, written at the start of a `disk_bytes` disk.
    pub(crate) fn disk_with_image(
        block_size: u64,
        image_bytes: u64,
        disk_bytes: u64,
        parts: &[(u64, u64)],
    ) -> Vec<u8> {
        let bs = block_size as usize;
        let mut disk = vec![0u8; disk_bytes as usize];
        let image_lbas = image_bytes / block_size;
        let last = image_lbas - 1;
        let entry_size = 128usize;
        let count = 128usize;
        let entries_lbas = (count * entry_size).div_ceil(bs) as u64;

        let mut entries = vec![0u8; count * entry_size];
        for (i, (first, end)) in parts.iter().enumerate() {
            let e = &mut entries[i * entry_size..(i + 1) * entry_size];
            e[..16].copy_from_slice(&LINUX_FS);
            e[16] = i as u8 + 1;
            put_u64(e, ENT_FIRST, *first);
            put_u64(e, ENT_LAST, *end);
        }

        let mut header = vec![0u8; 92];
        header[..8].copy_from_slice(GPT_SIGNATURE);
        put_u32(&mut header, 8, 0x0001_0000);
        put_u32(&mut header, HDR_SIZE, 92);
        put_u64(&mut header, HDR_MY_LBA, 1);
        put_u64(&mut header, HDR_ALTERNATE_LBA, last);
        put_u64(&mut header, HDR_FIRST_USABLE, 2 + entries_lbas);
        put_u64(&mut header, HDR_LAST_USABLE, last - entries_lbas - 1);
        put_u64(&mut header, HDR_ENTRIES_LBA, 2);
        put_u32(&mut header, HDR_ENTRY_COUNT, count as u32);
        put_u32(&mut header, HDR_ENTRY_SIZE, entry_size as u32);
        put_u32(&mut header, HDR_ENTRIES_CRC, crc32(&entries));
        seal(&mut header);

        let mut backup = header.clone();
        put_u64(&mut backup, HDR_MY_LBA, last);
        put_u64(&mut backup, HDR_ALTERNATE_LBA, 1);
        put_u64(&mut backup, HDR_ENTRIES_LBA, last - entries_lbas);
        seal(&mut backup);

        disk[MBR_TYPE] = MBR_PROTECTIVE_TYPE;
        put_u32(&mut disk, MBR_SIZE_LBA, (image_lbas - 1) as u32);
        disk[bs..bs + 92].copy_from_slice(&header);
        disk[2 * bs..2 * bs + entries.len()].copy_from_slice(&entries);
        let be = ((last - entries_lbas) as usize) * bs;
        disk[be..be + entries.len()].copy_from_slice(&entries);
        disk[last as usize * bs..last as usize * bs + 92].copy_from_slice(&backup);
        disk
    }

    fn cidata(min_bytes: u64) -> NewPartition {
        NewPartition {
            type_guid: [0xA2; 16],
            unique_guid: [0x11; 16],
            name: "CIDATA",
            min_bytes,
            align_bytes: MIB,
        }
    }

    /// Read the backup header of `disk` the way a reader that trusts only it would.
    fn backup_header(disk: &[u8], block_size: u64) -> Vec<u8> {
        let bs = block_size as usize;
        let primary = &disk[bs..bs + 92];
        let alt = u64_at(primary, HDR_ALTERNATE_LBA) as usize;
        disk[alt * bs..alt * bs + 92].to_vec()
    }

    #[test]
    fn crc32_matches_the_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn relocates_the_backup_and_adds_the_partition_at_the_end() {
        for bs in [512u64, 4096] {
            let image = 64 * MIB;
            let size = 256 * MIB;
            let first = MIB / bs;
            let mut disk = disk_with_image(bs, image, size, &[(first, (60 * MIB) / bs)]);
            let mut dev = Cursor::new(&mut disk);

            let mut table = GptTable::read(&mut dev, bs, size).unwrap();
            table.relocate_backup().unwrap();
            let placed = table.add_partition(&cidata(8 * MIB)).unwrap();
            table.write(&mut dev).unwrap();

            let disk_lbas = size / bs;
            assert_eq!(placed.number, 2);
            assert_eq!(placed.first_lba % (MIB / bs), 0, "aligned start");
            let bytes = (placed.last_lba - placed.first_lba + 1) * bs;
            assert!((8 * MIB..9 * MIB).contains(&bytes), "{bytes} bytes");

            // The written table reads back, with valid CRCs, ending at the disk's end.
            let reread = GptTable::read(&mut dev, bs, size).unwrap();
            assert_eq!(u64_at(&reread.header, HDR_ALTERNATE_LBA), disk_lbas - 1);
            assert_eq!(u64_at(&reread.header, HDR_LAST_USABLE), placed.last_lba);
            let backup = backup_header(dev.get_ref(), bs);
            assert_eq!(&backup[..8], GPT_SIGNATURE);
            assert_eq!(header_crc(&backup), u32_at(&backup, HDR_CRC));
            assert_eq!(u64_at(&backup, HDR_MY_LBA), disk_lbas - 1);
            assert_eq!(
                u32_at(&dev.get_ref()[..], MBR_SIZE_LBA) as u64,
                disk_lbas - 1
            );

            // The old backup header in what is now free space is gone.
            let old = ((image / bs) - 1) as usize * bs as usize;
            assert_ne!(&dev.get_ref()[old..old + 8], GPT_SIGNATURE);
        }
    }

    #[test]
    fn names_the_entry_in_utf16() {
        let mut disk = disk_with_image(512, 32 * MIB, 64 * MIB, &[(2048, 4096)]);
        let mut dev = Cursor::new(&mut disk);
        let mut table = GptTable::read(&mut dev, 512, 64 * MIB).unwrap();
        table.relocate_backup().unwrap();
        let placed = table.add_partition(&cidata(8 * MIB)).unwrap();
        let entry = &table.entries[(placed.number as usize - 1) * 128..][..128];
        let name: Vec<u16> = entry[ENT_NAME..ENT_NAME + 12]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&name).unwrap(), "CIDATA");
    }

    #[test]
    fn refuses_when_the_image_fills_the_disk() {
        let size = 64 * MIB;
        let mut disk = disk_with_image(512, size, size, &[(2048, (size / 512) - 40)]);
        let mut dev = Cursor::new(&mut disk);
        let mut table = GptTable::read(&mut dev, 512, size).unwrap();
        table.relocate_backup().unwrap();
        assert!(matches!(
            table.add_partition(&cidata(8 * MIB)),
            Err(GptError::NoSpace)
        ));
    }

    #[test]
    fn refuses_a_disk_without_a_gpt_or_with_a_bad_crc() {
        let mut blank = vec![0u8; 4 * MIB as usize];
        assert!(matches!(
            GptTable::read(&mut Cursor::new(&mut blank), 512, 4 * MIB),
            Err(GptError::NoGpt)
        ));

        let mut disk = disk_with_image(512, 32 * MIB, 64 * MIB, &[(2048, 4096)]);
        disk[2 * 512] ^= 0xFF; // corrupt the entry table
        assert!(matches!(
            GptTable::read(&mut Cursor::new(&mut disk), 512, 64 * MIB),
            Err(GptError::BadGpt)
        ));
    }

    #[test]
    fn refuses_an_image_larger_than_the_disk() {
        let mut disk = disk_with_image(512, 64 * MIB, 64 * MIB, &[(2048, 4096)]);
        assert!(matches!(
            GptTable::read(&mut Cursor::new(&mut disk), 512, 32 * MIB),
            Err(GptError::ImageLargerThanDisk)
        ));
    }

    #[test]
    fn removes_the_partition_again() {
        let mut disk = disk_with_image(512, 32 * MIB, 64 * MIB, &[(2048, 4096)]);
        let mut dev = Cursor::new(&mut disk);
        let mut table = GptTable::read(&mut dev, 512, 64 * MIB).unwrap();
        table.relocate_backup().unwrap();
        let placed = table.add_partition(&cidata(8 * MIB)).unwrap();
        table.write(&mut dev).unwrap();

        let mut table = GptTable::read(&mut dev, 512, 64 * MIB).unwrap();
        table.remove_partition(placed.number);
        table.write(&mut dev).unwrap();
        let reread = GptTable::read(&mut dev, 512, 64 * MIB).unwrap();
        assert_eq!(reread.last_used_lba(), 4096);
    }

    /// Whether the backup entry array `disk`'s backup header points at matches its CRC.
    fn backup_array_is_intact(disk: &[u8], block_size: u64) -> bool {
        let bs = block_size as usize;
        let backup = backup_header(disk, block_size);
        let len =
            u32_at(&backup, HDR_ENTRY_COUNT) as usize * u32_at(&backup, HDR_ENTRY_SIZE) as usize;
        let at = u64_at(&backup, HDR_ENTRIES_LBA) as usize * bs;
        crc32(&disk[at..at + len]) == u32_at(&backup, HDR_ENTRIES_CRC)
    }

    #[test]
    fn the_new_backup_array_survives_an_old_backup_header_inside_it() {
        for bs in [512u64, 4096] {
            let size = 64 * MIB;
            let entries_lbas = (128 * 128u64).div_ceil(bs);
            for short in 1..=entries_lbas {
                let image = size - short * bs;
                let mut disk = disk_with_image(bs, image, size, &[(MIB / bs, (16 * MIB) / bs)]);
                let mut dev = Cursor::new(&mut disk);
                let mut table = GptTable::read(&mut dev, bs, size).unwrap();
                table.relocate_backup().unwrap();
                table.add_partition(&cidata(8 * MIB)).unwrap();
                table.write(&mut dev).unwrap();

                assert!(
                    backup_array_is_intact(dev.get_ref(), bs),
                    "block size {bs}, image {short} LBAs short of the disk end"
                );
                GptTable::read(&mut dev, bs, size).unwrap();
            }
        }
    }

    /// Apply `edit` to the primary header and entries of `disk`, then store the
    /// entries where the edited header points and reseal both CRCs, as a malformed
    /// but CRC-valid image would.
    fn reseal(disk: &mut [u8], block_size: u64, edit: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>)) {
        let bs = block_size as usize;
        let mut header = disk[bs..bs + 92].to_vec();
        let len =
            u32_at(&header, HDR_ENTRY_COUNT) as usize * u32_at(&header, HDR_ENTRY_SIZE) as usize;
        let at = u64_at(&header, HDR_ENTRIES_LBA) as usize * bs;
        let mut entries = disk[at..at + len].to_vec();
        edit(&mut header, &mut entries);
        let at = u64_at(&header, HDR_ENTRIES_LBA) as usize * bs;
        disk[at..at + len].copy_from_slice(&entries);
        put_u32(&mut header, HDR_ENTRIES_CRC, crc32(&entries));
        seal(&mut header);
        disk[bs..bs + 92].copy_from_slice(&header);
    }

    /// An edit of a primary header and its entries, for [`reseal`].
    type HeaderEdit = Box<dyn Fn(&mut Vec<u8>, &mut Vec<u8>)>;

    #[test]
    fn refuses_a_crc_valid_header_whose_regions_are_not_ordered() {
        let size = 64 * MIB;
        let image_lbas = (32 * MIB) / 512;
        let cases: [(&str, HeaderEdit); 8] = [
            (
                "alternate on the MBR",
                Box::new(|h, _| put_u64(h, HDR_ALTERNATE_LBA, 0)),
            ),
            (
                "alternate on the primary header",
                Box::new(|h, _| put_u64(h, HDR_ALTERNATE_LBA, 1)),
            ),
            (
                "alternate in the primary array",
                Box::new(|h, _| put_u64(h, HDR_ALTERNATE_LBA, 20)),
            ),
            (
                "entry array in the free tail",
                Box::new(move |h, _| put_u64(h, HDR_ENTRIES_LBA, image_lbas + 100)),
            ),
            (
                "first usable after last usable",
                Box::new(|h, _| {
                    let past = u64_at(h, HDR_LAST_USABLE) + 1;
                    put_u64(h, HDR_FIRST_USABLE, past);
                }),
            ),
            (
                "first usable inside the entry array",
                Box::new(|h, _| put_u64(h, HDR_FIRST_USABLE, 3)),
            ),
            (
                "an entry with first after last",
                Box::new(|_, e| {
                    put_u64(&mut e[..128], ENT_FIRST, 4096);
                    put_u64(&mut e[..128], ENT_LAST, 2048);
                }),
            ),
            (
                "an entry past last usable",
                Box::new(|h, e| {
                    let past = u64_at(h, HDR_LAST_USABLE) + 1;
                    put_u64(&mut e[..128], ENT_LAST, past);
                }),
            ),
        ];
        for (name, edit) in cases {
            let mut disk = disk_with_image(512, 32 * MIB, size, &[(2048, 4096)]);
            reseal(&mut disk, 512, |h, e| edit(h, e));
            assert!(
                matches!(
                    GptTable::read(&mut Cursor::new(&mut disk), 512, size),
                    Err(GptError::BadGpt)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn an_unused_entry_is_not_checked_against_the_usable_range() {
        let size = 64 * MIB;
        let mut disk = disk_with_image(512, 32 * MIB, size, &[(2048, 4096)]);
        reseal(&mut disk, 512, |_, e| {
            put_u64(&mut e[128..256], ENT_LAST, u64::MAX)
        });
        GptTable::read(&mut Cursor::new(&mut disk), 512, size).unwrap();
    }

    #[test]
    fn zero_range_clears_exactly_the_partition() {
        let mut disk = vec![0xFFu8; 4 * MIB as usize];
        zero_range(&mut Cursor::new(&mut disk), 512, 2048, 4095).unwrap();
        assert!(disk[..MIB as usize].iter().all(|&b| b == 0xFF));
        assert!(disk[MIB as usize..2 * MIB as usize].iter().all(|&b| b == 0));
        assert!(disk[2 * MIB as usize..].iter().all(|&b| b == 0xFF));
    }
}
