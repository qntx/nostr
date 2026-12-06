//! Admission policy for relay URLs learned from untrusted event data.

use std::net::{Ipv4Addr, Ipv6Addr};

use nk_core::RelayUrl;

/// A relay URL learned from untrusted event data that passed the admission
/// policy.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedUrl(RelayUrl);

impl AdmittedUrl {
    /// The admitted relay URL.
    #[must_use]
    pub const fn as_url(&self) -> &RelayUrl {
        &self.0
    }

    /// Consumes the wrapper and returns the admitted relay URL.
    #[must_use]
    pub fn into_url(self) -> RelayUrl {
        self.0
    }
}

impl AsRef<RelayUrl> for AdmittedUrl {
    fn as_ref(&self) -> &RelayUrl {
        self.as_url()
    }
}

/// The untrusted-relay admission switches.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Admission {
    /// Admit plain `ws://` URLs on non-`.onion` hosts.
    pub(crate) allow_insecure: bool,
    /// Admit loopback, private, link-local, and local-hostname relays.
    pub(crate) allow_private_hosts: bool,
}

/// Admits `url` when it satisfies every enabled policy. Plain `ws://` is
/// insecure except on `.onion` hosts; private hosts are refused by default
/// because untrusted event data must not steer clients at local networks.
pub(crate) fn admit(url: &RelayUrl, policy: Admission) -> Option<AdmittedUrl> {
    let parsed = url::Url::parse(url.as_str()).ok()?;
    if parsed.scheme() == "ws"
        && !policy.allow_insecure
        && parsed
            .host_str()
            .is_none_or(|host| host.strip_suffix(".onion").is_none())
    {
        return None;
    }
    if !policy.allow_private_hosts {
        let host = parsed.host()?;
        if is_private_host(&host) {
            return None;
        }
    }
    Some(AdmittedUrl(url.clone()))
}

/// Parses and admits `raw`; parse failures are inadmissible.
pub(crate) fn admit_str(raw: &str, policy: Admission) -> Option<AdmittedUrl> {
    admit(&RelayUrl::parse(raw).ok()?, policy)
}

/// RFC 1918 private networks, RFC 3927 link-local, loopback, and the
/// unspecified network (connecting to `0.0.0.0` reaches the local host on
/// Linux and macOS, so it is loopback-equivalent).
const PRIVATE_IPV4: &[(Ipv4Addr, u8)] = &[
    // RFC 1122: "this host on this network"; loopback-equivalent in practice.
    (Ipv4Addr::UNSPECIFIED, 8),
    // RFC 1122: loopback.
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    // RFC 1918: private internets.
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    // RFC 1918: private internets.
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    // RFC 1918: private internets.
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    // RFC 3927: IPv4 link-local.
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];

/// RFC 4291 unspecified/loopback/link-local and RFC 4193 unique-local
/// addresses.
const PRIVATE_IPV6: &[(Ipv6Addr, u8)] = &[
    // RFC 4291: unspecified.
    (Ipv6Addr::UNSPECIFIED, 128),
    // RFC 4291: loopback.
    (Ipv6Addr::LOCALHOST, 128),
    // RFC 4291: link-local unicast.
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // RFC 4193: unique-local.
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// One hostname rule in [`PRIVATE_HOSTNAME_RULES`].
#[derive(Clone, Copy, Debug)]
enum HostnameRule {
    /// The complete normalized hostname.
    Exact(&'static str),
    /// A leading-dot suffix, so the bare TLD-like name is not matched.
    Suffix(&'static str),
}

/// Local-resolution names that must not be reached through untrusted relay
/// hints.
const PRIVATE_HOSTNAME_RULES: &[HostnameRule] = &[
    // RFC 6761: localhost.
    HostnameRule::Exact("localhost"),
    // RFC 6761: localhost subdomains.
    HostnameRule::Suffix(".localhost"),
    // RFC 6762: multicast DNS.
    HostnameRule::Suffix(".local"),
];

/// Whether `host` is loopback, private, link-local, or locally resolved.
///
/// Hostname matching strips one trailing dot and ASCII-lowercases first.
/// IPv4-mapped IPv6 addresses are classified by their embedded IPv4 address.
pub(crate) fn is_private_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => is_private_hostname(domain),
        url::Host::Ipv4(address) => is_private_ipv4(*address),
        url::Host::Ipv6(address) => is_private_ipv6(*address),
    }
}

/// Whether a host string is private. Unparseable input is treated as private:
/// refusing is the wrong-safe outcome because the caller cannot prove that the
/// host is public, and genuinely invalid names fail later anyway.
#[cfg(feature = "http")]
pub(crate) fn is_private_host_str(host: &str) -> bool {
    let Ok(parsed) = url::Host::parse(host) else {
        return true;
    };
    match &parsed {
        url::Host::Domain(domain) => is_private_host(&url::Host::Domain(domain.as_str())),
        url::Host::Ipv4(address) => is_private_host(&url::Host::Ipv4(*address)),
        url::Host::Ipv6(address) => is_private_host(&url::Host::Ipv6(*address)),
    }
}

/// Hostname rules after stripping one trailing dot and ASCII-lowercasing.
fn is_private_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    PRIVATE_HOSTNAME_RULES.iter().any(|rule| match rule {
        HostnameRule::Exact(exact) => host == *exact,
        HostnameRule::Suffix(suffix) => host.ends_with(suffix),
    })
}

/// IPv4 table lookup.
fn is_private_ipv4(address: Ipv4Addr) -> bool {
    PRIVATE_IPV4
        .iter()
        .any(|&(network, prefix)| ipv4_in_cidr(address, network, prefix))
}

/// IPv6 table lookup, with IPv4-mapped addresses classified as IPv4.
fn is_private_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = ipv4_mapped(address) {
        return is_private_ipv4(mapped);
    }
    PRIVATE_IPV6
        .iter()
        .any(|&(network, prefix)| ipv6_in_cidr(address, network, prefix))
}

/// Extracts the embedded address from `::ffff:0:0/96` (RFC 4291 IPv4-mapped
/// IPv6 addresses).
const fn ipv4_mapped(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] = address.octets() else {
        return None;
    };
    Some(Ipv4Addr::new(a, b, c, d))
}

/// IPv4 CIDR membership by high-bit comparison.
fn ipv4_in_cidr(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    (u32::from(address) ^ u32::from(network)) >> (32 - prefix) == 0
}

/// IPv6 CIDR membership by high-bit comparison.
fn ipv6_in_cidr(address: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    (u128::from(address) ^ u128::from(network)) >> (128 - prefix) == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use super::*;

    const VECTOR: &str = include_str!("../../../../vectors/core/untrusted-relay-url.json");

    #[test]
    fn shared_untrusted_relay_url_vector() {
        let value: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        assert_eq!(value.get("capability").unwrap(), "core.untrusted-relay-url");
        for case in value.get("cases").unwrap().as_array().unwrap() {
            let input = case["url"].as_str().unwrap();
            let normalized = RelayUrl::parse(input).unwrap();
            let parsed = url::Url::parse(normalized.as_str()).unwrap();
            assert_eq!(
                is_private_host(&parsed.host().unwrap()),
                case["private"].as_bool().unwrap(),
                "{input} host class"
            );
            let admitted = case["admitted"].as_object().unwrap();
            for (name, policy) in [
                ("default", Admission::default()),
                (
                    "allowInsecure",
                    Admission {
                        allow_insecure: true,
                        allow_private_hosts: false,
                    },
                ),
                (
                    "allowPrivateHosts",
                    Admission {
                        allow_insecure: false,
                        allow_private_hosts: true,
                    },
                ),
                (
                    "allowBoth",
                    Admission {
                        allow_insecure: true,
                        allow_private_hosts: true,
                    },
                ),
            ] {
                let got = admit_str(input, policy).map(|url| url.as_url().as_str().to_owned());
                let want = admitted[name].as_str().map(str::to_owned);
                assert_eq!(got, want, "{input} under {name}");
            }
        }
    }

    #[test]
    fn onion_ws_is_secure_for_admission() {
        let url = RelayUrl::parse("ws://abcdefghij.onion").unwrap();
        assert!(admit(&url, Admission::default()).is_some());
    }

    #[cfg(feature = "http")]
    #[test]
    fn host_strings_fail_closed() {
        assert!(is_private_host_str("localhost"));
        assert!(is_private_host_str("printer.local"));
        assert!(is_private_host_str("127.0.0.1"));
        assert!(is_private_host_str("127.1"));
        assert!(is_private_host_str("0x7f.0.0.1"));
        assert!(is_private_host_str("foo.localhost"));
        assert!(is_private_host_str("not a host"));
        assert!(!is_private_host_str("example.com"));
    }
}
