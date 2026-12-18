//! The `oci://<registry>[:<port>]/<repository>[:<tag>]` form of `beskar7.target` (§8.3).

use std::fmt;

use crate::image::ImageError;

/// Starts a `beskar7.target` that names an image in an OCI registry.
pub const OCI_SCHEME: &str = "oci://";
/// Longest tag the OCI distribution spec allows.
const MAX_TAG_CHARS: usize = 128;

/// A parsed `oci://` reference. The tag is informational: it is logged, never resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciReference {
    /// `host[:port]` of the registry.
    pub registry: String,
    /// Repository path, without the tag.
    pub repository: String,
    /// The tag, when the reference has one.
    pub tag: Option<String>,
}

impl OciReference {
    /// Parse `url`, applying the same rules as the controller. A digest inside the
    /// reference is refused: `beskar7.target-digest` is the only one (§8.3).
    pub fn parse(url: &str) -> Result<Self, ImageError> {
        Self::parse_parts(url).ok_or(ImageError::InvalidReference)
    }

    fn parse_parts(url: &str) -> Option<Self> {
        let (registry, path) = url.strip_prefix(OCI_SCHEME)?.split_once('/')?;
        let (repository, tag) = match path.split_once(':') {
            Some((repository, tag)) => (repository, Some(tag)),
            None => (path, None),
        };
        let valid = is_registry(registry)
            && repository.split('/').all(is_path_component)
            && tag.is_none_or(is_tag);
        valid.then(|| Self {
            registry: registry.to_string(),
            repository: repository.to_string(),
            tag: tag.map(str::to_string),
        })
    }
}

impl fmt::Display for OciReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{OCI_SCHEME}{}/{}", self.registry, self.repository)?;
        match &self.tag {
            Some(tag) => write!(f, ":{tag}"),
            None => Ok(()),
        }
    }
}

/// `host` or `host:port`.
fn is_registry(registry: &str) -> bool {
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    host.starts_with(|c: char| c.is_ascii_alphanumeric())
        && host.ends_with(|c: char| c.is_ascii_alphanumeric())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && port.is_none_or(is_port)
}

fn is_port(port: &str) -> bool {
    port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Lowercase alphanumeric runs joined by `.`, `_`, `__` or dashes.
fn is_path_component(component: &str) -> bool {
    let is_alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    component.starts_with(is_alnum)
        && component.ends_with(is_alnum)
        && component
            .split(is_alnum)
            .all(|sep| matches!(sep, "." | "_" | "__") || sep.chars().all(|c| c == '-'))
}

fn is_tag(tag: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    tag.len() <= MAX_TAG_CHARS
        && tag.starts_with(is_word)
        && tag.chars().all(|c| is_word(c) || matches!(c, '.' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_references_are_split_and_round_trip() {
        for (url, registry, repository, tag) in [
            ("oci://ghcr.io/org/img:v1", "ghcr.io", "org/img", Some("v1")),
            ("oci://10.0.0.1:5000/img", "10.0.0.1:5000", "img", None),
            (
                "oci://r.example/a.b/c__d/e--f:_T.1-x",
                "r.example",
                "a.b/c__d/e--f",
                Some("_T.1-x"),
            ),
        ] {
            let r = OciReference::parse(url).expect(url);
            assert_eq!(r.registry, registry);
            assert_eq!(r.repository, repository);
            assert_eq!(r.tag.as_deref(), tag);
            assert_eq!(r.to_string(), url);
        }
    }

    #[test]
    fn invalid_references_are_refused() {
        let long_tag = format!("oci://r.example/img:{}", "a".repeat(MAX_TAG_CHARS + 1));
        let digest = format!("oci://r.example/img@sha256:{}", "a".repeat(64));
        let tag_and_digest = format!("oci://r.example/img:v1@sha256:{}", "a".repeat(64));
        for url in [
            "https://r.example/img",
            "oci://",
            "oci://r.example",
            "oci://r.example/",
            "oci:///img",
            "oci://user@r.example/img",
            "oci://r.example:/img",
            "oci://r.example:+80/img",
            "oci://r.example:99999/img",
            "oci://-r.example/img",
            "oci://r.example/Img",
            "oci://r.example/a//b",
            "oci://r.example/../img",
            "oci://r.example/a..b",
            "oci://r.example/a___b",
            "oci://r.example/img:",
            "oci://r.example/img:.v1",
            "oci://r.example/img:v1:v2",
            "oci://r.example/img?x=y",
            "oci://r.example/img v1",
            &long_tag,
            &digest,
            &tag_and_digest,
        ] {
            assert!(
                matches!(OciReference::parse(url), Err(ImageError::InvalidReference)),
                "{url:?} should be refused"
            );
        }
    }
}
