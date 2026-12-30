//! Target disk requirements: the `beskar7.disk-*` parameters and their matcher
//! (contract v5.4, section 5.1).

use std::fmt;

use crate::cmdline::SingleValue;
use crate::probe::disk::{TYPE_HDD, TYPE_NVME, TYPE_SSD};
use crate::report::Disk;

/// The cmdline key of the smallest allowed size.
const MIN_GB_KEY: &str = "beskar7.disk-min-gb";
/// The cmdline key of the largest allowed size.
const MAX_GB_KEY: &str = "beskar7.disk-max-gb";
/// The cmdline key of the disk type.
const TYPE_KEY: &str = "beskar7.disk-type";
/// The cmdline key of the percent-encoded model pattern.
const MODEL_KEY: &str = "beskar7.disk-model";

/// The types a requirement can name, as the report spells them.
const DISK_TYPES: [&str; 3] = [TYPE_HDD, TYPE_SSD, TYPE_NVME];
/// The largest size value, an `int32` in the controller's API.
const MAX_SIZE_GB: u64 = i32::MAX as u64;
/// The longest model pattern, once decoded.
const MAX_MODEL_LEN: usize = 64;
/// Any run of characters in a model pattern, an empty one too.
const WILDCARD: char = '*';
const HEX_RADIX: u32 = 16;

/// What the target disk must look like; a field that is `None` accepts any disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskRequirements {
    /// Smallest allowed `sizeGB`, inclusive.
    pub min_size_gb: Option<u64>,
    /// Largest allowed `sizeGB`, inclusive.
    pub max_size_gb: Option<u64>,
    /// The `type`, spelled as in the report.
    pub disk_type: Option<&'static str>,
    /// Pattern for the whole `model`, decoded, with `*` as the only wildcard.
    pub model: Option<String>,
}

/// Why the `beskar7.disk-*` parameters are refused as a set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequirementsError {
    /// A size is not a whole number in range.
    #[error("{0} is not a whole number from 1 to {MAX_SIZE_GB}")]
    Size(&'static str),
    /// No disk can meet both sizes.
    #[error("{MIN_GB_KEY} is above {MAX_GB_KEY}")]
    MinAboveMax,
    /// The type is not one the report uses.
    #[error("{TYPE_KEY} is not HDD, SSD or NVMe")]
    Type,
    /// The model is malformed, empty, too long or not printable ASCII.
    #[error("{MODEL_KEY} is not 1 to {MAX_MODEL_LEN} percent-encoded printable ASCII characters")]
    Model,
    /// One parameter has two different values.
    #[error("{0} is given twice with different values")]
    Conflict(&'static str),
    /// The requirements come together with a pin.
    #[error("beskar7.disk is given together with beskar7.disk-*")]
    WithPin,
}

/// The first field of a disk that misses the requirements.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mismatch {
    /// The disk is smaller than the minimum.
    #[error("{size_gb} GB is below the minimum of {min_size_gb} GB")]
    TooSmall {
        /// The disk's `sizeGB`.
        size_gb: u64,
        /// The required minimum.
        min_size_gb: u64,
    },
    /// The disk is larger than the maximum.
    #[error("{size_gb} GB is above the maximum of {max_size_gb} GB")]
    TooLarge {
        /// The disk's `sizeGB`.
        size_gb: u64,
        /// The required maximum.
        max_size_gb: u64,
    },
    /// The disk has another type.
    #[error("type {actual:?} is not {wanted:?}")]
    Type {
        /// The disk's `type`.
        actual: String,
        /// The required type.
        wanted: &'static str,
    },
    /// The model does not match the pattern.
    #[error("model {actual:?} does not match {pattern:?}")]
    Model {
        /// The disk's `model`.
        actual: String,
        /// The required pattern.
        pattern: String,
    },
}

impl DiskRequirements {
    /// Check a disk by its report entry, so the controller gets the same answer.
    pub fn check(&self, disk: &Disk) -> Result<(), Mismatch> {
        let size_gb = disk.size_gb;
        if let Some(min_size_gb) = self.min_size_gb.filter(|&min| size_gb < min) {
            return Err(Mismatch::TooSmall {
                size_gb,
                min_size_gb,
            });
        }
        if let Some(max_size_gb) = self.max_size_gb.filter(|&max| size_gb > max) {
            return Err(Mismatch::TooLarge {
                size_gb,
                max_size_gb,
            });
        }
        if let Some(wanted) = self.disk_type.filter(|&wanted| disk.disk_type != wanted) {
            return Err(Mismatch::Type {
                actual: disk.disk_type.clone(),
                wanted,
            });
        }

        match &self.model {
            Some(pattern) if !model_matches(pattern, &disk.model) => Err(Mismatch::Model {
                actual: disk.model.clone(),
                pattern: pattern.clone(),
            }),
            _ => Ok(()),
        }
    }
}

impl fmt::Display for DiskRequirements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields = [
            self.min_size_gb.map(|gb| format!("at least {gb} GB")),
            self.max_size_gb.map(|gb| format!("at most {gb} GB")),
            self.disk_type.map(|t| format!("type {t}")),
            self.model.as_ref().map(|m| format!("model {m:?}")),
        ];
        let set: Vec<_> = fields.into_iter().flatten().collect();

        f.write_str(&set.join(", "))
    }
}

/// The `beskar7.disk-*` values as they are on the cmdline, not checked yet.
#[derive(Debug, Default)]
pub(crate) struct RawDiskRequirements<'a> {
    min_gb: SingleValue<'a>,
    max_gb: SingleValue<'a>,
    disk_type: SingleValue<'a>,
    model: SingleValue<'a>,
}

impl<'a> RawDiskRequirements<'a> {
    /// The value slot of a cmdline key, or `None` when it is not one of the four.
    pub(crate) fn slot(&mut self, key: &str) -> Option<&mut SingleValue<'a>> {
        match key {
            MIN_GB_KEY => Some(&mut self.min_gb),
            MAX_GB_KEY => Some(&mut self.max_gb),
            TYPE_KEY => Some(&mut self.disk_type),
            MODEL_KEY => Some(&mut self.model),
            _ => None,
        }
    }

    /// Validate and decode the values; `Ok(None)` when none of the four is given.
    pub(crate) fn parse(&self) -> Result<Option<DiskRequirements>, RequirementsError> {
        let requirements = DiskRequirements {
            min_size_gb: single(&self.min_gb, MIN_GB_KEY)?
                .map(|v| parse_size(v).ok_or(RequirementsError::Size(MIN_GB_KEY)))
                .transpose()?,
            max_size_gb: single(&self.max_gb, MAX_GB_KEY)?
                .map(|v| parse_size(v).ok_or(RequirementsError::Size(MAX_GB_KEY)))
                .transpose()?,
            disk_type: single(&self.disk_type, TYPE_KEY)?
                .map(|v| parse_type(v).ok_or(RequirementsError::Type))
                .transpose()?,
            model: single(&self.model, MODEL_KEY)?
                .map(|v| parse_model(v).ok_or(RequirementsError::Model))
                .transpose()?,
        };

        if let (Some(min), Some(max)) = (requirements.min_size_gb, requirements.max_size_gb) {
            if min > max {
                return Err(RequirementsError::MinAboveMax);
            }
        }

        Ok((requirements != DiskRequirements::default()).then_some(requirements))
    }
}

/// The one value given for `key`, if any.
fn single<'a>(
    raw: &SingleValue<'a>,
    key: &'static str,
) -> Result<Option<&'a str>, RequirementsError> {
    if raw.conflict {
        return Err(RequirementsError::Conflict(key));
    }

    Ok(raw.value)
}

/// A size in GB; digits only, since `u64::from_str` also takes a leading `+`.
fn parse_size(value: &str) -> Option<u64> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    value
        .parse()
        .ok()
        .filter(|gb| (1..=MAX_SIZE_GB).contains(gb))
}

fn parse_type(value: &str) -> Option<&'static str> {
    DISK_TYPES.into_iter().find(|&t| t == value)
}

/// The decoded model pattern, if it is 1 to [`MAX_MODEL_LEN`] printable ASCII characters.
fn parse_model(value: &str) -> Option<String> {
    let model = percent_decode(value)?;
    let printable = model.bytes().all(|b| b == b' ' || b.is_ascii_graphic());

    (printable && (1..=MAX_MODEL_LEN).contains(&model.len())).then_some(model)
}

/// Decode `%XX` once; `None` when a `%` is not followed by two hex digits.
fn percent_decode(value: &str) -> Option<String> {
    let mut parts = value.split('%');
    let mut decoded = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (hex, rest) = part.split_at_checked(2)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        decoded.push(u8::from_str_radix(hex, HEX_RADIX).ok()?);
        decoded.extend_from_slice(rest.as_bytes());
    }

    String::from_utf8(decoded).ok()
}

/// Whether the whole `model` matches `pattern`, where only [`WILDCARD`] is special.
fn model_matches(pattern: &str, model: &str) -> bool {
    let Some((prefix, rest)) = pattern.split_once(WILDCARD) else {
        return pattern == model;
    };
    let (middle, suffix) = rest.rsplit_once(WILDCARD).unwrap_or(("", rest));

    let Some(mut unmatched) = model
        .strip_prefix(prefix)
        .and_then(|m| m.strip_suffix(suffix))
    else {
        return false;
    };

    // The leftmost place for each part leaves the most room for the next one.
    for part in middle.split(WILDCARD) {
        let Some((_, after)) = unmatched.split_once(part) else {
            return false;
        };
        unmatched = after;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const GOLDEN_DISK_MATCH: &str = include_str!("../test/contract/golden_disk_match.json");

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MatchFixture {
        cases: Vec<MatchCase>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MatchCase {
        name: String,
        requirement: CaseRequirement,
        disk: CaseDisk,
        #[serde(rename = "match")]
        matches: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseRequirement {
        #[serde(rename = "minSizeGB")]
        min_size_gb: Option<u64>,
        #[serde(rename = "maxSizeGB")]
        max_size_gb: Option<u64>,
        #[serde(rename = "type")]
        disk_type: Option<String>,
        model: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaseDisk {
        model: String,
        #[serde(rename = "sizeGB")]
        size_gb: u64,
        #[serde(rename = "type")]
        disk_type: String,
    }

    /// Parse one `key=value` pair per item, as the cmdline parser does.
    fn parse(
        params: &[(&str, &'static str)],
    ) -> Result<Option<DiskRequirements>, RequirementsError> {
        let mut raw = RawDiskRequirements::default();
        for (key, value) in params {
            raw.slot(key).expect("a disk key").set(value);
        }

        raw.parse()
    }

    fn parsed_model(value: &'static str) -> Option<String> {
        parse(&[(MODEL_KEY, value)])
            .expect(value)
            .expect("requirements")
            .model
    }

    #[test]
    fn every_golden_case_matches_as_the_contract_says() {
        let fixture: MatchFixture =
            serde_json::from_str(GOLDEN_DISK_MATCH).expect("decode the match fixture");
        assert!(!fixture.cases.is_empty());

        for case in fixture.cases {
            let requirements = DiskRequirements {
                min_size_gb: case.requirement.min_size_gb,
                max_size_gb: case.requirement.max_size_gb,
                disk_type: case
                    .requirement
                    .disk_type
                    .map(|t| parse_type(&t).expect("a known type")),
                model: case.requirement.model,
            };
            let disk = Disk {
                name: "/dev/sda".into(),
                model: case.disk.model,
                size_gb: case.disk.size_gb,
                disk_type: case.disk.disk_type,
                serial_number: String::new(),
            };

            let got = requirements.check(&disk);
            assert_eq!(got.is_ok(), case.matches, "{}: {got:?}", case.name);
        }
    }

    #[test]
    fn the_model_is_decoded_once_before_wildcards() {
        assert_eq!(parsed_model("ACME%20SSD*").as_deref(), Some("ACME SSD*"));
        assert_eq!(parsed_model("ACME%2A").as_deref(), Some("ACME*"));
        assert_eq!(parsed_model("ACME%2a").as_deref(), Some("ACME*"));
        assert_eq!(parsed_model("ACME%2520SSD").as_deref(), Some("ACME%20SSD"));
    }

    #[test]
    fn valid_limits_are_accepted() {
        let longest = "%41".repeat(MAX_MODEL_LEN);
        assert_eq!(parse_model(&longest), Some("A".repeat(MAX_MODEL_LEN)));
        assert_eq!(parse_size("1"), Some(1));
        assert_eq!(parse_size("0400"), Some(400));
        assert_eq!(parse_size("2147483647"), Some(MAX_SIZE_GB));
        assert!(parse(&[(MIN_GB_KEY, "400"), (MAX_GB_KEY, "400")]).is_ok());
    }

    #[test]
    fn invalid_values_are_refused() {
        for size in [
            "",
            "0",
            "+400",
            "-1",
            "4e2",
            "400GB",
            "2147483648",
            "99999999999999999999",
        ] {
            for key in [MIN_GB_KEY, MAX_GB_KEY] {
                assert_eq!(
                    parse(&[(key, size)]),
                    Err(RequirementsError::Size(key)),
                    "{size:?}"
                );
            }
        }
        for disk_type in ["", "nvme", "SAS"] {
            assert_eq!(
                parse(&[(TYPE_KEY, disk_type)]),
                Err(RequirementsError::Type)
            );
        }
        for model in [
            "", "A%", "A%2", "A%2G", "A%+1", "A%\u{e9}", "A%0A", "A%7F", "%C3%A9", "\u{e9}",
        ] {
            assert_eq!(
                parse(&[(MODEL_KEY, model)]),
                Err(RequirementsError::Model),
                "{model:?}"
            );
        }
        assert_eq!(parse_model(&"A".repeat(MAX_MODEL_LEN + 1)), None);
        assert_eq!(
            parse(&[(MIN_GB_KEY, "401"), (MAX_GB_KEY, "400")]),
            Err(RequirementsError::MinAboveMax)
        );
    }

    #[test]
    fn no_parameter_means_no_requirements() {
        assert_eq!(parse(&[]), Ok(None));
    }

    #[test]
    fn the_log_line_names_only_the_fields_that_are_set() {
        let requirements = DiskRequirements {
            min_size_gb: Some(400),
            model: Some("ACME SSD*".into()),
            ..DiskRequirements::default()
        };
        assert_eq!(
            requirements.to_string(),
            r#"at least 400 GB, model "ACME SSD*""#
        );
    }
}
