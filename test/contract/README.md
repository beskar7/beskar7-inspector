# Contract fixtures (vendored, contract `v5.5`)

These files are **byte-copies** of the canonical wire-contract fixtures in the
[beskar7](https://github.com/beskar7/beskar7) repo
(`test/contract/*`, spec: `docs/inspector-contract.md`). **beskar7 is the single
source of truth**; this inspector never edits them by hand — it vendors them and
pins the immutable beskar7 git tag they were taken from.

| File | What it is |
|---|---|
| `VERSION` | the one-line contract version marker (`v5.5`); the Rust `CONTRACT_VERSION` must equal its trimmed value |
| `CONTRACT_REF` | the pinned beskar7 tag (`contract/v5.5`) the copies were taken from, the ref the CI drift job fetches |
| `golden_inspection_report.json` | the inspection-report POST body the inspector produces, incl. `pciDevices` (v5.1, §6) |
| `golden_boot_cmdline.txt` | the byte-exact iPXE `/boot` render, incl. `beskar7.provider-id` (v4.2 deploy-path, §5/§9.1) and `beskar7.handoff=power-off` (v5.2) |
| `golden_provider_id_artifact.json` | descriptor of the `/oem/beskar7/provider-id` `COS_OEM` artifact the inspector writes (v4.2, §9.1 5.4) |
| `golden_inspect_boot_cmdline.txt` | the byte-exact iPXE `/boot` render of an inspect boot, without a claim's parameters (v4.5, §5/§9.4) |
| `golden_network_data_artifact.json` | the `/network-data` endpoint (path, cap, `200`/`404`/`409`) and the `/oem/beskar7/network-data` `COS_OEM` artifact the inspector writes (v4.3, §4.6, §9.1 5.4) |
| `golden_generic_boot_cmdline.txt` | the byte-exact iPXE `/boot` render of a `Generic` machine, with `beskar7.layout=generic beskar7.hostname` (v5, §5) and `beskar7.handoff=power-off` (v5.2) |
| `golden_config_drive_artifact.json` | descriptor of the `CIDATA` config drive the inspector adds for `Generic` (placement, size, types, files, `meta-data`) (v5, §9.5) |
| `golden_oci_boot_cmdline.txt` | the byte-exact iPXE `/boot` render for an `oci://` image (v5.3, §5/§8.3) |
| `golden_disk_requirements_boot_cmdline.txt` | the byte-exact iPXE `/boot` render of a machine with all four `beskar7.disk-*` parameters (v5.4, section 5.1) |
| `golden_disk_match.json` | requirements, disks and whether they match, run by the matchers of both repos (v5.4, section 5.1) |
| `golden_ca_der_boot_cmdline.txt` | the byte-exact iPXE `/boot` render with the callback CA as `beskar7.ca-der` (v5.5, section 5) |
| `golden_callback_ca.pem` | the two CA certificates `golden_ca_der_boot_cmdline.txt` carries, as a PEM file (v5.5, section 5) |

## Dual-repo anti-drift (Option D)

The vendored copies are the shared guard against the producer (this inspector)
and the consumer (the controller) drifting apart. Two mechanisms enforce it:

- **CI `contract-sync` job** (`.github/workflows/ci.yml`) — fetches beskar7's
  canonical files at `CONTRACT_REF` and `diff`s each against the vendored copy;
  any single-byte delta fails. It also re-asserts `CONTRACT_VERSION == VERSION`.
  This is the only step that reaches across repos.
- **Behavioral tests** — run purely against these vendored copies (no network):

  | Repo | Test | Asserts |
  |---|---|---|
  | beskar7-inspector | `tests/contract.rs`, `src/{cmdline,client,deploy,disk_requirements}.rs` | the report round-trips losslessly and emits the expected aggregates; `beskar7.provider-id` parses from the golden cmdline; the inspect cmdline parses as inspect mode; both claim cmdlines parse to the power-off handoff and the inspect one to none; the `oci://` target parses as a valid reference; the four `beskar7.disk-*` parameters parse, and the matcher agrees with every case of `golden_disk_match.json`; `beskar7.ca-der` holds the same certificates as `golden_callback_ca.pem`; the four v4.5 report fields decode and are omitted when unknown; the v5.1 `pciDevices` decode sorted, in their hex forms, with the expected bridge and GPU counts; the `provider-id` artifact is written 0600/root, no trailing newline, matching the golden artifact; the `/network-data` path, cap and statuses match, and the `network-data` artifact is written 0600/root, byte-verbatim; `CONTRACT_VERSION == VERSION.trim()` |
  | beskar7 | `controllers/*_contract_test.go` | the same bytes decode into the Go types, round-trip, and the renders match `buildBootIPXEScript`/`providerID()` |

Adopting a new contract version means bumping `CONTRACT_REF` + `VERSION` and
re-vendoring every file here in one change; a schema change alone (without the
matching beskar7 tag) is caught by the failing `contract-sync` diff.

## Canonical aggregates

The fixture describes a dual-socket Dell PowerEdge R750xa:

| Quantity | Value | Why it matters |
|---|---|---|
| CPU packages | 2 | one entry per physical package (§6.1) |
| Total cores | 64 | the controller sums `cpus[].cores` for `MinCPUCores` |
| DIMMs | 4 × `32GiB` | one entry per populated DIMM; capacity carries a unit suffix |
| Total disk | 1920 GB (2 × 960) | the controller sums `disks[].sizeGB` for `MinDiskGB` |
| NICs | 3 | first NIC carries 2 IPs (incl. IPv6): `ipAddresses` is a real array |
| PCI devices | 9 | 2 bridges (class `06`), 2 NVIDIA GPUs (vendor `10de`, class `0302`) |

> **Memory suffix gotcha.** `capacity` must end in `GB`/`GiB`/`MB`/`MiB`/`TB`/`TiB`
> (§6.1); a bare integer is rejected by the controller. The controller reads
> `32GiB` as IEC (× 1024) and truncates to decimal GB — `32GiB` → 34 GB — so the
> matching beskar7 test expects 34, not 32. The inspector test only locks the
> suffix and structural counts; the GB conversion is the controller's.

Every modelled field is populated (non-zero) so the round-trip is lossless under
the contract's `omitempty` semantics.
