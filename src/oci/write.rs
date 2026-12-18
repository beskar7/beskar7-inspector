//! Writing an [`ImagePlan`] to the target disk (§8.3).

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::time::Instant;

use super::manifest::ImagePlan;
use super::registry::{verify_blob, Registry};
use crate::clean::{zero_ranges, Extent};
use crate::image::{ImageError, Progress, ProgressWriter};
use crate::logger::{format_bytes, TARGET_IMAGE};

/// `BLKZEROOUT` takes ranges aligned to the logical block size, which this is a multiple of.
const ZERO_ALIGN_BYTES: u64 = 64 * 1024;

// BLKZEROOUT = _IO(0x12, 127), with a pointer to {start, length} in bytes.
nix::ioctl_write_ptr_bad!(blkzeroout, nix::request_code_none!(0x12, 127), [u64; 2]);

/// A disk the image is written to.
pub trait TargetDevice: Write + Seek {
    /// Make `range` read as zeros.
    fn zero(&mut self, range: Extent) -> io::Result<()>;
}

/// The whole-disk block device node.
impl TargetDevice for File {
    fn zero(&mut self, range: Extent) -> io::Result<()> {
        let (edges, middle) = split_aligned(range);
        zero_ranges(self, &edges)?;
        let Some(middle) = middle else {
            return Ok(());
        };
        // SAFETY: the fd is open for writing and the ioctl only reads the two u64s.
        unsafe { blkzeroout(self.as_raw_fd(), &[middle.start, middle.len]) }?;
        Ok(())
    }
}

/// Split `range` into its aligned middle and the unaligned edges around it.
fn split_aligned(range: Extent) -> (Vec<Extent>, Option<Extent>) {
    let end = range.end();
    let aligned_start = range.start.next_multiple_of(ZERO_ALIGN_BYTES);
    let aligned_end = end - end % ZERO_ALIGN_BYTES;
    if aligned_start >= aligned_end {
        return (vec![range], None);
    }
    let edges = [(range.start, aligned_start), (aligned_end, end)]
        .into_iter()
        .filter(|(start, end)| start < end)
        .map(|(start, end)| Extent {
            start,
            len: end - start,
        })
        .collect();
    let middle = Extent {
        start: aligned_start,
        len: aligned_end - aligned_start,
    };
    (edges, Some(middle))
}

/// Zero the gaps of `plan`, then stream every chunk to its offset and verify it.
pub(super) fn write_plan<D: TargetDevice>(
    registry: &mut Registry,
    plan: &ImagePlan,
    dev: &mut D,
) -> Result<(), ImageError> {
    let started = Instant::now();
    let zeroed: u64 = plan.gaps.iter().map(|gap| gap.len).sum();
    log::info!(target: TARGET_IMAGE, "zeroing {}", format_bytes(zeroed));
    for gap in &plan.gaps {
        dev.zero(*gap).map_err(ImageError::Write)?;
    }
    log::info!(
        target: TARGET_IMAGE,
        "zeroed in {}s",
        started.elapsed().as_secs()
    );

    let started = Instant::now();
    let total = plan.download_bytes();
    let mut progress = Progress::new(Some(total), started);
    let mut done = 0;
    for chunk in &plan.chunks {
        registry.fetch_blob(&chunk.blob, |body| {
            dev.seek(SeekFrom::Start(chunk.offset))
                .map_err(ImageError::Write)?;
            let mut sink = ProgressWriter {
                inner: &mut *dev,
                written: done,
                progress: &mut progress,
            };
            verify_blob(body, &chunk.blob, &mut sink)
        })?;
        done += chunk.blob.size;
    }
    log::info!(
        target: TARGET_IMAGE,
        "{} written in {}s, every digest verified",
        format_bytes(total),
        started.elapsed().as_secs()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u64 = ZERO_ALIGN_BYTES;

    fn ext(start: u64, len: u64) -> Extent {
        Extent { start, len }
    }

    #[test]
    fn a_range_is_split_at_the_alignment() {
        assert_eq!(split_aligned(ext(A, 2 * A)), (vec![], Some(ext(A, 2 * A))));
        assert_eq!(
            split_aligned(ext(512, 3 * A)),
            (
                vec![ext(512, A - 512), ext(3 * A, 512)],
                Some(ext(A, 2 * A))
            )
        );
        assert_eq!(
            split_aligned(ext(0, A + 1)),
            (vec![ext(A, 1)], Some(ext(0, A)))
        );
    }

    #[test]
    fn a_range_without_an_aligned_block_is_all_edge() {
        assert_eq!(split_aligned(ext(512, 512)), (vec![ext(512, 512)], None));
        let across = ext(A - 512, 1024);
        assert_eq!(split_aligned(across), (vec![across], None));
    }
}
