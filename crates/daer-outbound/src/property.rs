// SPDX-License-Identifier: AGPL-3.0-only

//! Node properties.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Protocol {
    Direct,
    Http,
    Socks5,
    /// Shadowsocks AEAD (SIP004). Stream ciphers are not represented: see
    /// [`crate::shadowsocks::crypto::Cipher`] for why.
    ShadowSocks,
    /// Trojan: a password-authenticated session inside TLS to the node.
    Trojan,
    /// AnyTLS: multiplexed session with traffic obfuscation inside TLS.
    AnyTls,
    /// Hysteria 2: proxy over QUIC with HTTP/3 authentication and UDP datagrams.
    Hysteria2,
    /// VLESS: a UUID-authenticated session, with any of the three security layers
    /// (ADR-0028). The identity is the protocol, not the handshake: `vless` over TLS and `vless`
    /// over REALITY are the same protocol.
    Vless,
    /// VMess AEAD (ADR-0030).
    Vmess,
}

impl Protocol {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Direct => "direct",
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::ShadowSocks => "ss",
            Self::Trojan => "trojan",
            Self::AnyTls => "anytls",
            Self::Hysteria2 => "hysteria2",
            Self::Vless => "vless",
            Self::Vmess => "vmess",
        }
    }
}

impl From<daer_proxy_protocols::ProxyProtocol> for Protocol {
    fn from(proto: daer_proxy_protocols::ProxyProtocol) -> Self {
        match proto {
            daer_proxy_protocols::ProxyProtocol::ShadowSocks => Self::ShadowSocks,
            daer_proxy_protocols::ProxyProtocol::Trojan => Self::Trojan,
            daer_proxy_protocols::ProxyProtocol::AnyTls => Self::AnyTls,
            daer_proxy_protocols::ProxyProtocol::Hysteria2 => Self::Hysteria2,
            daer_proxy_protocols::ProxyProtocol::Vless => Self::Vless,
            daer_proxy_protocols::ProxyProtocol::Vmess => Self::Vmess,
        }
    }
}

/// What a dialer is, independent of how it connects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// Original provider label before canonical ID normalization.
    pub remark: String,
    pub name: String,
    /// `host:port` of the proxy server; empty for the direct dialer.
    pub address: String,
    pub server: String,
    pub protocol: Protocol,
    pub udp: bool,
    pub subscription_name: String,
    /// How this node protects the session, for diagnostics.
    ///
    /// Derived from the link **without reading the secret**: it names the cipher or the TLS
    /// profile, never the password. A diagnostic that printed a credential would make a bug
    /// report a credential leak.
    pub security: Security,
}

/// The protection a node provides, as a diagnostic identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Security {
    /// No protection: a `direct` node.
    None,
    /// Plaintext to a proxy (`socks5`, `http`): credentials, if any, are on the wire.
    Plaintext,
    /// TLS to the node.
    Tls {
        /// The name presented in the handshake.
        server_name: String,
        /// Whether the link asked to skip certificate verification.
        allow_insecure_requested: bool,
    },
    /// An authenticated cipher inside the proxy protocol.
    Cipher {
        /// The cipher as the link spells it, or the reason it could not be parsed.
        name: String,
        /// True when the cipher provides integrity protection.
        authenticated: bool,
    },
    /// REALITY: authenticated by the ClientHello tag, not by the certificate chain.
    ///
    /// Deliberately its own variant rather than [`Self::Tls`]. The certificate a REALITY
    /// server presents belongs to the impersonated site, so reporting `tls sni=…` would
    /// claim a guarantee the session does not provide. See ADR-0010.
    Reality {
        /// The site being impersonated.
        server_name: String,
    },
}

impl Security {
    /// A one-line description, safe to log and to print.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::Plaintext => "plaintext".to_owned(),
            Self::Tls {
                server_name,
                allow_insecure_requested,
            } => {
                let mut text = format!("tls sni={server_name}");
                if *allow_insecure_requested {
                    // The operator explicitly chose this; the security report must show it
                    // rather than present a verified-TLS claim that is not true.
                    text.push_str(" (allowInsecure requested)");
                }
                text
            }
            Self::Cipher {
                name,
                authenticated,
            } => {
                if *authenticated {
                    format!("cipher {name}")
                } else {
                    format!("cipher {name} (unauthenticated, rejected)")
                }
            }
            Self::Reality { server_name } => {
                format!("reality impersonating {server_name}")
            }
        }
    }

    /// True when this build can vouch that the session is protected.
    #[must_use]
    pub const fn is_confidential(&self) -> bool {
        matches!(
            self,
            Self::Tls { .. } | Self::Cipher { .. } | Self::Reality { .. }
        )
    }
}

impl Property {
    /// Builds properties directly from a typed configuration [`daer_config::Node`].
    pub fn from_node(node: &daer_config::Node) -> Self {
        let name = node.name.clone().unwrap_or_else(|| node.default_name());
        let (protocol, udp, security) = match &node.endpoint {
            daer_config::NodeEndpoint::Socks5(_) => (
                Protocol::Socks5,
                // A SOCKS5 UDP associate is a direct session with the proxy server. If the
                // server is reached through a detour, the associate would take the local UDP
                // path and bypass the chain; the node is TCP-only (ADR-0044).
                node.detour.is_none(),
                Security::Plaintext,
            ),
            daer_config::NodeEndpoint::Http(_) => (Protocol::Http, false, Security::Plaintext),
            daer_config::NodeEndpoint::Shadowsocks(n) => (
                Protocol::ShadowSocks,
                true,
                Security::Cipher {
                    name: n.method.clone(),
                    authenticated: true,
                },
            ),
            daer_config::NodeEndpoint::Trojan(n) => (
                Protocol::Trojan,
                true,
                Security::Tls {
                    server_name: n.tls.sni.clone().unwrap_or_else(|| n.server.clone()),
                    allow_insecure_requested: n.tls.allow_insecure,
                },
            ),
            daer_config::NodeEndpoint::AnyTls(n) => (
                Protocol::AnyTls,
                true,
                Security::Tls {
                    server_name: n.tls.sni.clone().unwrap_or_else(|| n.server.clone()),
                    allow_insecure_requested: n.tls.allow_insecure,
                },
            ),
            daer_config::NodeEndpoint::Hysteria2(n) => (
                Protocol::Hysteria2,
                true,
                Security::Tls {
                    server_name: n.tls.sni.clone().unwrap_or_else(|| n.server.clone()),
                    allow_insecure_requested: n.tls.allow_insecure,
                },
            ),
            // The security layer decides what is reported, not the protocol: a `vless` node over
            // plain TLS is not REALITY, and claiming it is would be a false statement about the
            // wire (ADR-0028).
            daer_config::NodeEndpoint::Vless(n) => (
                Protocol::Vless,
                true,
                security_property(&n.security, &n.server),
            ),
            daer_config::NodeEndpoint::Vmess(n) => (
                Protocol::Vmess,
                true,
                match &n.security {
                    daer_config::SecurityConfig::None {} => Security::Cipher {
                        name: "vmess-aead".into(),
                        authenticated: true,
                    },
                    security => security_property(security, &n.server),
                },
            ),
        };

        Self {
            remark: node.endpoint.name().unwrap_or_default().to_owned(),
            name,
            address: node.default_name(),
            server: node
                .endpoint
                .server_port()
                .0
                .trim_matches(['[', ']'])
                .to_owned(),
            protocol,
            udp: udp && !node.link_options.disable_udp,
            subscription_name: node.subscription_name().to_owned(),
            security,
        }
    }

    pub fn direct() -> Self {
        Self {
            name: "direct".to_owned(),
            remark: String::new(),
            address: String::new(),
            server: String::new(),
            protocol: Protocol::Direct,
            udp: true,
            subscription_name: String::new(),
            security: Security::None,
        }
    }
}

/// Reports what security layer a parsed node actually applies.
///
/// A report that called every `vless` node REALITY would be wrong for a node over plain TLS,
/// and a wrong report about which handshake is on the wire trains an operator to ignore the
/// report (ADR-0028).
fn security_property(security: &daer_config::SecurityConfig, server: &str) -> Security {
    match security {
        daer_config::SecurityConfig::None {} => Security::None,
        daer_config::SecurityConfig::Tls(tls) => Security::Tls {
            server_name: tls.sni.clone().unwrap_or_else(|| server.to_owned()),
            allow_insecure_requested: tls.allow_insecure,
        },
        // REALITY's ClientHello is built by `daer-proxy-protocols` byte by byte, not by a
        // netune fingerprint preset: `RealityParams` carries an SNI, a public key, a short-id
        // and an ALPN list, and no fingerprint. Reporting `fp=<alpn[0]>` here (which is what
        // this did) put a value in a report that no code path reads, and reading `h2` where a
        // fingerprint belongs is worse than reading nothing. The honest report is what the
        // layer actually holds.
        daer_config::SecurityConfig::Reality(reality) => Security::Reality {
            server_name: reality.sni.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_properties_match_the_parsed_link_without_credentials() {
        let mut node = daer_config::Node::from_link("socks://u:secret@192.0.2.1:1080#HK").unwrap();
        node.subscription = Some("panel".into());
        let property = Property::from_node(&node);
        assert_eq!(property.protocol, Protocol::Socks5);
        assert_eq!(property.address, "192.0.2.1:1080");
        assert_eq!(property.subscription_name, "panel");
        assert!(!format!("{property:?}").contains("secret"));
        assert!(daer_config::Node::from_link("tuic://secret@192.0.2.1:443").is_err());
    }

    #[test]
    fn a_detoured_socks5_node_does_not_advertise_datagrams() {
        let mut node =
            daer_config::Node::from_link("socks5://127.0.0.1:1080#outer").expect("node parses");
        assert!(
            Property::from_node(&node).udp,
            "a direct SOCKS5 node carries UDP"
        );
        node.detour = Some("inner".to_owned());
        assert!(
            !Property::from_node(&node).udp,
            "a SOCKS5 UDP associate would bypass the chain, so the node is TCP-only"
        );
    }
}
