//! Name resolution that keeps a registry from steering requests at local addresses.

use std::fmt;
use std::io;
use std::net::IpAddr;

use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

/// Loopback address the tests use as blob storage on another host; release builds refuse it.
pub(super) const TEST_STORAGE_HOST: &str = "127.0.0.2";

/// A redirect or token realm led to a loopback, link-local or unspecified address.
#[derive(Debug, thiserror::Error)]
#[error("refused a loopback or link-local address")]
pub(super) struct LocalAddress;

/// Whether `e` is a [`LocalAddress`] refusal.
pub(super) fn is_local_address(e: &ureq::Error) -> bool {
    let ureq::Error::Io(e) = e else {
        return false;
    };
    e.get_ref().is_some_and(|inner| inner.is::<LocalAddress>())
}

/// Resolves every host, but only the registry's own may have a local address.
pub(super) struct RegistryResolver {
    inner: DefaultResolver,
    registry_host: String,
}

impl RegistryResolver {
    /// `registry` is the `host[:port]` of the reference.
    pub(super) fn new(registry: &str) -> Self {
        let host = registry.split_once(':').map_or(registry, |(host, _)| host);
        Self {
            inner: DefaultResolver::default(),
            registry_host: host.to_string(),
        }
    }

    fn may_be_local(&self, uri: &Uri) -> bool {
        let is_exempt = |host: &str| {
            host.eq_ignore_ascii_case(&self.registry_host)
                || (cfg!(test) && host == TEST_STORAGE_HOST)
        };
        uri.host().is_some_and(is_exempt)
    }
}

impl fmt::Debug for RegistryResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryResolver")
            .field("registry_host", &self.registry_host)
            .finish_non_exhaustive()
    }
}

impl Resolver for RegistryResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.inner.resolve(uri, config, timeout)?;
        if !self.may_be_local(uri) && addrs.iter().any(|addr| is_local(addr.ip())) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, LocalAddress).into());
        }
        Ok(addrs)
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_link_local() || ip.is_unspecified(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unicast_link_local() || ip.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_are_told_from_routable_ones() {
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "::ffff:169.254.0.1",
        ] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "172.22.0.1",
            "192.0.2.1",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn only_the_registry_host_is_exempt() {
        let resolver = RegistryResolver::new("Registry.example:5000");
        let may_be_local = |uri: &'static str| resolver.may_be_local(&Uri::from_static(uri));
        assert!(may_be_local("https://registry.example:5000/v2/"));
        assert!(may_be_local("http://registry.example/token"));
        assert!(!may_be_local("http://auth.registry.example/token"));
    }
}
