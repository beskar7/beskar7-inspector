//! The `BLKZEROOUT` path, which only a block device has.

use std::env;

use super::*;

/// The device the ignored test overwrites; `scripts/test-block-device.sh` sets it.
const DEVICE_VAR: &str = "BESKAR7_TEST_BLOCK_DEVICE";
const IMAGE_BYTES: usize = 1024 * 1024;
const TAIL_BYTES: usize = 128 * 1024;

#[test]
#[ignore = "overwrites the block device in BESKAR7_TEST_BLOCK_DEVICE"]
fn a_sparse_image_on_a_block_device_leaves_no_old_data() {
    let path = env::var(DEVICE_VAR).expect("the device to overwrite");
    let fixture = Fixture::sized(
        IMAGE_BYTES,
        &[
            (200 * 1024, vec![1; 100 * 1024]),
            (700 * 1024 + 512, vec![2; 5000]),
        ],
    );
    let server = Server::start(fixture.handler());
    let mut device = File::options().read(true).write(true).open(&path).unwrap();
    device
        .write_all(&vec![DIRTY; IMAGE_BYTES + TAIL_BYTES])
        .unwrap();
    device.sync_all().unwrap();

    let limits = Limits {
        retry_delay: Duration::ZERO,
        ..Limits::default()
    };
    let registry = Registry::connect(&server.reference(), limits).expect("registry");
    let disk_bytes = (IMAGE_BYTES + TAIL_BYTES) as u64;
    OciImage::resolve_from(registry, &fixture.digest(), disk_bytes)
        .and_then(|mut image| image.write_to(&mut device))
        .expect("deploy");
    device.sync_all().unwrap();

    let mut disk = vec![0; IMAGE_BYTES + TAIL_BYTES];
    let mut device = File::open(&path).unwrap();
    device.read_exact(&mut disk).unwrap();
    let (image, tail) = disk.split_at(IMAGE_BYTES);
    assert!(image == fixture.expected, "the image or a gap is wrong");
    assert!(tail.iter().all(|b| *b == DIRTY), "zeroed past the image");
}
