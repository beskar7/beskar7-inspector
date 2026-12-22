//! The `Bearer` challenge of an OCI registry's `401` (§8.3).

use ureq::http::header::{HeaderMap, WWW_AUTHENTICATE};

/// The authentication scheme of registry tokens.
pub(super) const BEARER: &str = "Bearer";
const PARAM_REALM: &str = "realm";
const PARAM_SERVICE: &str = "service";
const PARAM_SCOPE: &str = "scope";

/// Where and how to ask for an anonymous token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BearerChallenge {
    pub(super) realm: String,
    pub(super) service: Option<String>,
    pub(super) scope: Option<String>,
}

impl BearerChallenge {
    /// The first usable `Bearer` challenge in `headers`.
    pub(super) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        headers
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(Self::parse)
    }

    fn parse(header: &str) -> Option<Self> {
        let (scheme, params) = header.trim().split_once(' ')?;
        if !scheme.eq_ignore_ascii_case(BEARER) {
            return None;
        }
        let params = auth_params(params);
        let param = |name: &str| {
            params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.to_string())
        };
        Some(Self {
            realm: param(PARAM_REALM)?,
            service: param(PARAM_SERVICE),
            scope: param(PARAM_SCOPE),
        })
    }
}

/// Split `key="value",key=value`; a quoted value may hold commas.
fn auth_params(mut rest: &str) -> Vec<(&str, &str)> {
    let mut params = Vec::new();
    while let Some((key, tail)) = rest.split_once('=') {
        let (value, tail) = match tail.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
            None => tail.split_once(',').unwrap_or((tail, "")),
        };
        params.push((key.trim_matches([' ', ',']), value.trim()));
        rest = tail;
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quoted_challenge_keeps_commas_inside_values() {
        let c = BearerChallenge::parse(
            r#"Bearer realm="https://auth.example/token",service="r.example", scope="repository:a/b:pull,push""#,
        )
        .expect("challenge");
        assert_eq!(c.realm, "https://auth.example/token");
        assert_eq!(c.service.as_deref(), Some("r.example"));
        assert_eq!(c.scope.as_deref(), Some("repository:a/b:pull,push"));
    }

    #[test]
    fn an_unquoted_challenge_parses_and_the_scheme_ignores_case() {
        let c = BearerChallenge::parse("bearer realm=http://a/t,service=s").expect("challenge");
        assert_eq!(c.realm, "http://a/t");
        assert_eq!(c.service.as_deref(), Some("s"));
        assert_eq!(c.scope, None);
    }

    #[test]
    fn other_schemes_and_a_missing_realm_are_not_usable() {
        assert_eq!(BearerChallenge::parse(r#"Basic realm="r""#), None);
        assert_eq!(BearerChallenge::parse(r#"Bearer service="s""#), None);
        assert_eq!(BearerChallenge::parse("Bearer"), None);
    }
}
