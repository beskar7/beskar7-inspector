#!/usr/bin/env bash
# Runs the BLKZEROOUT test on throwaway loop devices with 512 and 4096 byte sectors. Needs sudo.
set -euo pipefail

test_name=a_sparse_image_on_a_block_device_leaves_no_old_data
work=$(mktemp -d)
device=

cleanup() {
  [ -z "$device" ] || sudo losetup --detach "$device"
  rm -rf "$work"
}
trap cleanup EXIT

cargo test --lib --no-run
for sector in 512 4096; do
  truncate --size 8M "$work/disk.img"
  device=$(sudo losetup --find --show --sector-size "$sector" "$work/disk.img")
  echo "testing $device with $sector byte sectors"
  sudo chown "$(id -u)" "$device"
  BESKAR7_TEST_BLOCK_DEVICE=$device cargo test --lib "$test_name" -- --ignored | tee "$work/log"
  # A renamed test would match nothing and still exit 0.
  grep -q '1 passed' "$work/log"
  sudo losetup --detach "$device"
  device=
  rm "$work/disk.img"
done
