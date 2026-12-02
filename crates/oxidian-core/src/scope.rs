//! Scope gate over an [`Allowlist`](crate::Allowlist).
//!
//! Decisions are pure. This module does not open sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::allowlist::Allowlist;
use crate::error::AllowlistError;

/// IPv6 address of the AWS instance metadata service.
const AWS_IPV6_METADATA: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Compiled allowlist used before any name is resolved or any socket is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopePolicy {
    allowlist: Allowlist,
}

impl ScopePolicy {
    pub fn new(allowlist: Allowlist) -> Self {
        Self { allowlist }
    }

    pub fn allowlist(&self) -> &Allowlist {
        &self.allowlist
    }

    pub fn admits_domain(&self, name: &str) -> bool {
        self.allowlist.admits_domain(name)
    }

    pub fn admits_ip(&self, address: IpAddr) -> bool {
        self.allowlist.admits_ip(address)
    }

    /// Classify `target` (a domain, address, or CIDR) without I/O.
    pub fn check(&self, target: &str) -> ScopeDecision {
        let target = target.trim();
        if target.is_empty() || target.len() > 253 {
            return ScopeDecision::rejected(target, ScopeReason::Invalid);
        }
        if let Ok(address) = target.parse::<IpAddr>() {
            return self.decide_address(target, address);
        }
        if let Ok(network) = target.parse::<ipnet::IpNet>() {
            return if self.allowlist.admits_network(network) {
                ScopeDecision::admitted(target, ScopeReason::AllowlistedNetwork)
            } else {
                ScopeDecision::rejected(target, ScopeReason::OutOfScope)
            };
        }
        if crate::normalize_domain(target).is_none() {
            return ScopeDecision::rejected(target, ScopeReason::Invalid);
        }
        if self.allowlist.admits_domain(target) {
            ScopeDecision::admitted(target, ScopeReason::AllowlistedDomain)
        } else {
            ScopeDecision::rejected(target, ScopeReason::OutOfScope)
        }
    }

    /// Pick a [`SocketAddr`] from addresses that were actually resolved.
    ///
    /// The name must be in scope. The returned address is the first resolved
    /// address that falls inside an allowlisted CIDR. Addresses outside that
    /// set, including cloud-metadata and other special-use answers, are skipped
    /// unless a listed CIDR contains them. Nothing is contacted.
    pub fn validated_socket(
        &self,
        name: &str,
        port: u16,
        resolved: &[IpAddr],
    ) -> Result<SocketAddr, AllowlistError> {
        if port == 0 || !self.allowlist.admits_domain(name) {
            return Err(AllowlistError::NotAllowlisted);
        }
        resolved
            .iter()
            .copied()
            .find(|address| self.allowlist.admits_ip(*address))
            .map(|address| SocketAddr::new(address, port))
            .ok_or(AllowlistError::NotAllowlisted)
    }

    fn decide_address(&self, target: &str, address: IpAddr) -> ScopeDecision {
        if self.allowlist.admits_ip(address) {
            ScopeDecision::admitted(target, ScopeReason::AllowlistedAddress)
        } else if let Some(kind) = special_use(address) {
            ScopeDecision::rejected(target, ScopeReason::SpecialUseBlocked { kind })
        } else {
            ScopeDecision::rejected(target, ScopeReason::OutOfScope)
        }
    }
}

/// Why a target was admitted or rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeReason {
    AllowlistedDomain,
    AllowlistedAddress,
    AllowlistedNetwork,
    OutOfScope,
    Invalid,
    SpecialUseBlocked { kind: SpecialUse },
}

impl ScopeReason {
    pub fn explanation(self) -> &'static str {
        match self {
            Self::AllowlistedDomain | Self::AllowlistedAddress | Self::AllowlistedNetwork => {
                "allowlisted"
            }
            Self::OutOfScope => "not on the allowlist",
            Self::Invalid => "not a domain or IP address",
            Self::SpecialUseBlocked {
                kind: SpecialUse::Rfc1918,
            } => "RFC1918 is blocked unless that network is explicitly allowlisted",
            Self::SpecialUseBlocked {
                kind: SpecialUse::Loopback,
            } => "loopback is blocked unless that address is explicitly allowlisted",
            Self::SpecialUseBlocked {
                kind: SpecialUse::CloudMetadata,
            } => "cloud metadata is blocked unless that address is explicitly allowlisted",
        }
    }
}

/// Result of checking one target against a [`ScopePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeDecision {
    pub target: String,
    pub admitted: bool,
    pub reason: ScopeReason,
}

impl ScopeDecision {
    fn admitted(target: &str, reason: ScopeReason) -> Self {
        Self {
            target: target.to_owned(),
            admitted: true,
            reason,
        }
    }

    fn rejected(target: &str, reason: ScopeReason) -> Self {
        Self {
            target: target.to_owned(),
            admitted: false,
            reason,
        }
    }
}

impl std::fmt::Display for ScopeDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.admitted {
            write!(f, "in scope: {}", self.target)
        } else {
            write!(
                f,
                "out of scope: {} ({})",
                self.target,
                self.reason.explanation()
            )
        }
    }
}

/// Ranges that are never implicit scan targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialUse {
    Rfc1918,
    Loopback,
    CloudMetadata,
}

/// Classify loopback, RFC1918, and well-known cloud metadata addresses.
///
/// IPv4-mapped IPv6 is classified as the embedded IPv4 address. Admission is
/// a separate question: a special-use address is still in scope when a listed
/// CIDR contains it.
pub fn special_use(address: IpAddr) -> Option<SpecialUse> {
    let address = match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    match address {
        IpAddr::V4(v4) => {
            if is_cloud_metadata_v4(v4) {
                Some(SpecialUse::CloudMetadata)
            } else if v4.is_loopback() {
                Some(SpecialUse::Loopback)
            } else if v4.is_private() {
                Some(SpecialUse::Rfc1918)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                Some(SpecialUse::Loopback)
            } else if v6 == AWS_IPV6_METADATA {
                Some(SpecialUse::CloudMetadata)
            } else {
                None
            }
        }
    }
}

fn is_cloud_metadata_v4(address: Ipv4Addr) -> bool {
    address == Ipv4Addr::new(169, 254, 169, 254)
        || address == Ipv4Addr::new(169, 254, 169, 253)
        || address == Ipv4Addr::new(100, 100, 100, 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn policy() -> ScopePolicy {
        let allow = Allowlist::compile(
            &["Example.COM.".to_owned()],
            &["192.0.2.0/24".to_owned(), "2001:db8::/32".to_owned()],
        )
        .unwrap();
        ScopePolicy::new(allow)
    }

    #[test]
    fn domain_suffix_matches_subdomains_only() {
        let policy = policy();
        assert_eq!(
            policy.check("example.com").reason,
            ScopeReason::AllowlistedDomain
        );
        assert!(policy.check("www.example.com").admitted);
        assert!(policy.check("a.b.example.com.").admitted);
        assert!(!policy.check("notexample.com").admitted);
        assert!(!policy.check("example.com.evil.test").admitted);
        assert!(!policy.check("example.org").admitted);
        assert_eq!(policy.check("*.example.com").reason, ScopeReason::Invalid);
        assert_eq!(
            policy.check("www.example.com").to_string(),
            "in scope: www.example.com"
        );
    }

    #[test]
    fn cidr_containment_admits_inner_addresses_and_networks() {
        let policy = policy();
        let inside: IpAddr = "192.0.2.10".parse().unwrap();
        let nested: IpAddr = "192.0.2.200".parse().unwrap();
        let outside: IpAddr = "198.51.100.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(policy.admits_ip(inside));
        assert!(policy.admits_ip(nested));
        assert!(!policy.admits_ip(outside));
        assert!(policy.admits_ip(v6));
        assert_eq!(
            policy.check("192.0.2.10").reason,
            ScopeReason::AllowlistedAddress
        );
        assert!(policy.check("192.0.2.0/25").admitted);
        assert!(policy.check("192.0.2.0/24").admitted);
        assert!(!policy.check("192.0.2.0/16").admitted);
        assert!(!policy.check("198.51.100.0/24").admitted);
        assert_eq!(
            policy.check("198.51.100.0/24").reason,
            ScopeReason::OutOfScope
        );
    }

    #[test]
    fn out_of_scope_targets_are_rejected() {
        let policy = policy();
        assert!(!policy.check("203.0.113.5").admitted);
        assert!(!policy.check("example.net").admitted);
        assert_eq!(policy.check("").reason, ScopeReason::Invalid);
        assert_eq!(
            policy.check("203.0.113.5").to_string(),
            "out of scope: 203.0.113.5 (not on the allowlist)"
        );
        let resolved = ["192.0.2.10".parse().unwrap()];
        assert!(policy
            .validated_socket("evil.test", 443, &resolved)
            .is_err());
        assert!(policy
            .validated_socket("www.example.com", 0, &resolved)
            .is_err());
        assert!(policy
            .validated_socket("www.example.com", 443, &[])
            .is_err());
    }

    #[test]
    fn special_use_is_blocked_unless_explicitly_allowlisted() {
        let policy = policy();
        assert_eq!(
            policy.check("10.1.2.3").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::Rfc1918
            }
        );
        assert_eq!(
            policy.check("172.16.0.5").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::Rfc1918
            }
        );
        assert_eq!(
            policy.check("192.168.1.1").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::Rfc1918
            }
        );
        assert_eq!(
            policy.check("127.0.0.1").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::Loopback
            }
        );
        assert_eq!(
            policy.check("::1").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::Loopback
            }
        );
        assert_eq!(
            policy.check("169.254.169.254").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::CloudMetadata
            }
        );
        assert_eq!(
            policy.check("169.254.169.253").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::CloudMetadata
            }
        );
        assert_eq!(
            policy.check("100.100.100.200").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::CloudMetadata
            }
        );
        assert_eq!(
            policy.check("fd00:ec2::254").reason,
            ScopeReason::SpecialUseBlocked {
                kind: SpecialUse::CloudMetadata
            }
        );
        let mapped: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        assert_eq!(special_use(mapped), Some(SpecialUse::CloudMetadata));

        let explicit = ScopePolicy::new(
            Allowlist::compile(
                &["example.com".to_owned()],
                &[
                    "10.0.0.0/8".to_owned(),
                    "127.0.0.1/32".to_owned(),
                    "169.254.169.254/32".to_owned(),
                ],
            )
            .unwrap(),
        );
        assert!(explicit.check("10.1.2.3").admitted);
        assert!(explicit.check("127.0.0.1").admitted);
        assert_eq!(
            explicit.check("169.254.169.254").reason,
            ScopeReason::AllowlistedAddress
        );
        assert!(!explicit.check("192.168.1.1").admitted);
        let sock = explicit
            .validated_socket("example.com", 80, &["169.254.169.254".parse().unwrap()])
            .unwrap();
        assert_eq!(sock.to_string(), "169.254.169.254:80");
    }

    #[test]
    fn rebinding_answers_connect_only_to_validated_addresses() {
        let policy = policy();
        let resolved = [
            "169.254.169.254".parse().unwrap(),
            "198.51.100.10".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
        ];
        let sock = policy
            .validated_socket("www.example.com", 443, &resolved)
            .unwrap();
        assert_eq!(sock, "192.0.2.10:443".parse().unwrap());

        let metadata_only = [
            "169.254.169.254".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
        ];
        assert!(policy
            .validated_socket("www.example.com", 443, &metadata_only)
            .is_err());
    }

    #[test]
    fn example_config_scope_matches_the_documentation_ranges() {
        let config = Config::parse(include_str!("../../../examples/lab.toml")).unwrap();
        let policy = config.scope().unwrap();
        assert!(policy.check("a.b.example.com").admitted);
        assert!(!policy.check("notexample.com").admitted);
        assert!(policy.check("192.0.2.15").admitted);
        assert!(!policy.check("192.0.2.0/16").admitted);
        assert!(!policy.check("10.0.0.1").admitted);
    }
}
