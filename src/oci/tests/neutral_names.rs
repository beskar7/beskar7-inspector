//! Images with the neutral names, in chunks and as one layer.

use super::*;

const ARTIFACT_TYPE: &str = "application/vnd.rawdisk.image.v1";
const CONFIG_TYPE: &str = "application/vnd.rawdisk.config.v1+json";
const CHUNK_TYPE: &str = "application/vnd.rawdisk.chunk.v1";
const OFFSET: &str = "rawdisk.chunk.offset";
const KUBESWIFT_CONFIG_TYPE: &str = "application/vnd.kubeswift.vmimage.config.v1+json";
const KUBESWIFT_CHUNK_TYPE: &str = "application/vnd.kubeswift.vmdisk.chunk.v1";
const KUBESWIFT_OFFSET: &str = "kubeswift.io/chunk-offset";
const EMPTY_TYPE: &str = "application/vnd.oci.empty.v1+json";

const NO_CONFIG: &str = "an image without a config needs one chunk at offset 0";
const BAD_OFFSET: &str = "a chunk offset is not valid";

/// `fixture` with the neutral names in place of KubeSwift's.
fn neutral(mut fixture: Fixture) -> Fixture {
    fixture.manifest["artifactType"] = json!(ARTIFACT_TYPE);
    fixture.manifest["config"]["mediaType"] = json!(CONFIG_TYPE);
    for layer in fixture.manifest["layers"].as_array_mut().unwrap() {
        layer["mediaType"] = json!(CHUNK_TYPE);
        layer["annotations"] = json!({OFFSET: layer["annotations"][KUBESWIFT_OFFSET]});
    }
    fixture
}

/// `fixture` with the empty config, which the registry does not even hold.
fn without_config(mut fixture: Fixture) -> Fixture {
    fixture.manifest["config"] = descriptor(EMPTY_TYPE, b"{}");
    fixture
}

/// `fixture` with a file name in place of the offset of `layer`, as `oras push` leaves it.
fn without_offset(mut fixture: Fixture, layer: usize) -> Fixture {
    fixture.manifest["layers"][layer]["annotations"] =
        json!({"org.opencontainers.image.title": "disk.raw"});
    fixture
}

/// What `oras push` makes of a disk of `size` bytes.
fn one_layer(size: usize) -> Fixture {
    let mut fixture = Fixture::sized(size, &[(0, vec![7; size])]);
    fixture.expected.resize(DISK_BYTES, DIRTY);
    without_config(without_offset(neutral(fixture), 0))
}

fn assert_deploys(fixture: &Fixture) {
    let server = Server::start(fixture.handler());
    let (result, disk) = deploy(&server, &fixture.digest(), DISK_BYTES);
    assert_eq!(result.expect("deploy"), TOTAL_BYTES as u64);
    assert!(disk == fixture.expected);
}

fn assert_refused(fixture: &Fixture, why: &str) {
    match refused_before_writing(fixture, DISK_BYTES) {
        ImageError::UnsupportedImage(reason) => assert_eq!(reason, why, "{}", fixture.manifest),
        other => panic!("expected UnsupportedImage, got {other:?}"),
    }
}

#[test]
fn a_chunked_image_deploys_under_the_neutral_names() {
    assert_deploys(&neutral(Fixture::sparse()));
}

#[test]
fn a_one_layer_image_is_the_whole_disk() {
    assert_deploys(&one_layer(TOTAL_BYTES));
}

#[test]
fn a_lone_chunk_with_a_config_starts_at_0_and_the_rest_is_zeroed() {
    let fixture = neutral(Fixture::new(&[(0, vec![7; 4096])]));
    assert_deploys(&without_offset(fixture, 0));
}

#[test]
fn a_one_layer_image_has_to_fit_the_disk_in_whole_sectors() {
    assert_refused(&one_layer(1000), "the disk size is not valid");
    assert_refused(&one_layer(0), "the disk size is not valid");
    assert!(matches!(
        refused_before_writing(&one_layer(TOTAL_BYTES), TOTAL_BYTES - 512),
        ImageError::TooLarge { .. }
    ));
}

#[test]
fn the_empty_config_needs_one_chunk_at_offset_0() {
    let moved = Fixture::new(&[(512, vec![7; 512])]);
    for fixture in [Fixture::sparse(), moved, Fixture::new(&[])] {
        assert_refused(&without_config(neutral(fixture)), NO_CONFIG);
    }
}

#[test]
fn one_of_several_chunks_without_an_offset_is_refused() {
    for layer in [0, 1] {
        let fixture = without_offset(neutral(Fixture::sparse()), layer);
        assert_refused(&fixture, BAD_OFFSET);
    }
}

#[test]
fn kubeswift_names_do_not_allow_a_one_layer_image() {
    let whole = || Fixture::new(&[(0, vec![7; TOTAL_BYTES])]);
    assert_refused(&without_offset(whole(), 0), BAD_OFFSET);
    assert_refused(&without_config(whole()), "unknown config type");
}

#[test]
fn a_mix_of_names_is_refused() {
    const OTHER_OFFSET: &str = "a chunk offset uses the other set of names";

    let mut config = neutral(Fixture::sparse());
    config.manifest["config"]["mediaType"] = json!(KUBESWIFT_CONFIG_TYPE);
    assert_refused(&config, "unknown config type");

    let mut chunk = neutral(Fixture::sparse());
    chunk.manifest["layers"][1]["mediaType"] = json!(KUBESWIFT_CHUNK_TYPE);
    assert_refused(&chunk, "unknown layer type");

    let mut lone_offset = one_layer(TOTAL_BYTES);
    lone_offset.manifest["layers"][0]["annotations"] = json!({KUBESWIFT_OFFSET: "4096"});
    assert_refused(&lone_offset, OTHER_OFFSET);

    let mut kubeswift = Fixture::sparse();
    kubeswift.manifest["layers"][0]["annotations"][OFFSET] = json!("16384");
    assert_refused(&kubeswift, OTHER_OFFSET);

    let mut kubeswift = Fixture::sparse();
    kubeswift.manifest["layers"][0]["mediaType"] = json!(CHUNK_TYPE);
    assert_refused(&kubeswift, "unknown layer type");
}

#[test]
fn a_push_without_our_media_types_is_refused() {
    let mut artifact = one_layer(TOTAL_BYTES);
    artifact.manifest["artifactType"] = json!("application/vnd.unknown.artifact.v1");
    assert_refused(&artifact, "unknown artifact type");

    let mut layer = one_layer(TOTAL_BYTES);
    layer.manifest["layers"][0]["mediaType"] = json!("application/vnd.oci.image.layer.v1.tar");
    assert_refused(&layer, "unknown layer type");
}
