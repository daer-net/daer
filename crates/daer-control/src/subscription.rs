// SPDX-License-Identifier: AGPL-3.0-only

//! Resolving `[[subscription]]` into the node pool.
//!
//! Stage fresh or revalidated cached nodes before constructing a generation (ADR-0062).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use daer_config::{Config, Node};
use daer_outbound::SocketConfig;
use daer_outbound::subscription::{
    self, Cache, Format, Snapshot, SubscriptionError, SubscriptionMetadata,
};

/// How long one subscription fetch may take, end to end.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// Where persisted subscription caches live.
///
/// Beside the configuration file, not in a system cache directory: the cache is a
/// copy of the operator's node list, and it must move with the configuration it
/// belongs to (a `/etc/daer` tree copied to another host keeps working).
#[must_use]
pub fn cache_directory(config_directory: &std::path::Path) -> PathBuf {
    config_directory.join("persist.d")
}

/// The same semantic import is used for live responses, cache replay and ad-hoc probes.
pub fn import_links(links: &[String]) -> Vec<Node> {
    import_with_options(
        links,
        &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
    )
}

fn import_with_options(links: &[String], options: &daer_outbound::DialerOptions) -> Vec<Node> {
    let mut dedup = daer_primitives::node_id::SlugDeduplicator::new();
    let mut nodes = Vec::new();
    for (index, url) in links.iter().enumerate() {
        let fragment = url
            .split_once('#')
            .map(|(_, fragment)| daer_primitives::encoding::percent_decode(fragment))
            .unwrap_or_default();
        let slug = dedup.next_slug(&fragment, index);
        let result = Node::from_link(url).and_then(|mut node| {
            node.name = Some(slug);
            node.endpoint.validate()?;
            daer_outbound::NodeDialer::from_node(&node, options.clone())
                .map_err(|_| "unsupported transport".to_owned())?;
            Ok(node)
        });
        match result {
            Ok(node) => nodes.push(node),
            Err(_) => {
                // Parser errors may contain untrusted URI values.
                let link = daer_observe::RedactedLink::new(url);
                daer_observe::warn!(daer_observe::EventCode::SubscriptionLinkRejected,
                    scheme = %link.scheme(), link = %link, index = index + 1,
                    "invalid or unsupported subscription link");
            }
        }
    }
    nodes
}

/// Report unsupported hints once per source. Never print URI data.
pub fn link_warnings(nodes: &[Node]) -> impl Iterator<Item = String> {
    let tfo = nodes
        .iter()
        .filter(|node| node.link_options.request_tfo)
        .count();
    let fp = nodes
        .iter()
        .filter(|node| node.link_options.request_fingerprint && !matches!(
            &node.endpoint,
            daer_config::NodeEndpoint::Vless(vless)
                if matches!(&vless.security, daer_config::SecurityConfig::Tls(tls) if tls.fingerprint.is_some())
        ))
        .count();
    [
        (tfo, "TCP Fast Open (tfo)"),
        (fp, "fingerprint (fp) outside TLS"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, hint)| format!("ignored unsupported {hint} on {count} node(s)"))
}

/// A successful import. A fallback always carries the reason for using the cache.
#[derive(Debug)]
pub struct ResolvedSubscription {
    pub name: String,
    pub accepted: usize,
    pub rejected: usize,
    pub format: Format,
    pub fetched_at: u64,
    pub metadata: SubscriptionMetadata,
    pub fallback: Option<SubscriptionError>,
}

impl std::fmt::Display for ResolvedSubscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} node(s) [{}]",
            self.name,
            self.accepted,
            self.format.as_str()
        )?;
        if self.rejected > 0 {
            write!(f, ", {} rejected", self.rejected)?;
        }
        if let Some(error) = &self.fallback {
            write!(
                f,
                " (from cache, fetched at Unix {}) — {error}",
                self.fetched_at
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub(crate) struct Staged {
    pub reports: Vec<ResolvedSubscription>,
    pub writes: Vec<(Cache, Snapshot)>,
    pub warnings: Vec<String>,
}

struct Import {
    snapshot: Snapshot,
    nodes: Vec<Node>,
}

impl Import {
    fn validate(
        snapshot: Snapshot,
        options: &daer_outbound::DialerOptions,
    ) -> Result<Self, SubscriptionError> {
        let nodes = import_with_options(&snapshot.links, options);
        if nodes.is_empty() {
            return Err(SubscriptionError::NoSupportedNodes);
        }
        Ok(Self { snapshot, nodes })
    }
}

/// Stage the complete pool. The loader publishes after checking detours and routed pools.
pub(crate) async fn resolve_subscriptions_with(
    config: &mut Config,
    config_directory: &std::path::Path,
    timeout: Duration,
    socket_config: SocketConfig,
    options: &daer_outbound::DialerOptions,
) -> anyhow::Result<Staged> {
    let mut staged = Staged::default();
    let mut imported = Vec::new();
    for sub in &config.subscription {
        let name = sub.name.as_str();
        let cache = sub
            .persist
            .then(|| Cache::new(cache_directory(config_directory), name));
        let fetched = subscription::fetch(&sub.url, timeout, socket_config.clone())
            .await
            .and_then(|decoded| Import::validate(Snapshot::new(decoded), options));
        let (import, fallback) = match fetched {
            Ok(import) => (import, None),
            Err(error) => {
                let cached = cache
                    .as_ref()
                    .map(Cache::read)
                    .transpose()
                    .with_context(|| {
                        format!("subscription {name:?} failed ({error}), cache unreadable")
                    })?
                    .flatten()
                    .with_context(|| {
                        format!("subscription {name:?} failed ({error}), no cache available")
                    })?;
                let import = Import::validate(cached, options).with_context(|| {
                    format!("subscription {name:?} failed ({error}), cache unusable")
                })?;
                (import, Some(error))
            }
        };
        let Import { snapshot, nodes } = import;
        let report = ResolvedSubscription {
            name: name.to_owned(),
            accepted: nodes.len(),
            rejected: snapshot
                .rejected
                .saturating_add(snapshot.links.len() - nodes.len()),
            format: snapshot.format,
            fetched_at: snapshot.fetched_at,
            metadata: snapshot.metadata.clone(),
            fallback,
        };
        if report.fallback.is_none()
            && let Some(cache) = cache
        {
            staged.writes.push((cache, snapshot));
        }
        if report.fallback.is_some() || report.rejected > 0 {
            staged.warnings.push(report.to_string());
        }
        staged.warnings.extend(
            link_warnings(&nodes).map(|warning| format!("subscription {name:?}: {warning}")),
        );
        for mut node in nodes {
            node.name = Some(daer_primitives::node_id::format_subscription_node(
                name,
                &node.label(),
            ));
            node.detour.clone_from(&sub.detour);
            node.subscription = Some(name.to_owned());
            imported.push(node);
        }
        staged.reports.push(report);
    }
    config.node.extend(imported);
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supported_tls_profiles_enter_the_pool() {
        let link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.0.2.1:443?encryption=none&security=tls&sni=example.com";
        let nodes = import_links(&[
            format!("{link}&fp=chrome#supported"),
            format!("{link}&fp=unknown-test-preset#unsupported"),
        ]);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].label(), "supported");
        assert!(link_warnings(&nodes).next().is_none());
    }

    fn snapshot(links: &[String]) -> Snapshot {
        Snapshot {
            links: links.to_vec(),
            metadata: Default::default(),
            format: Format::Plain,
            rejected: 0,
            fetched_at: 1,
        }
    }

    fn config_with(source: &str) -> Config {
        daer_config::toml_config::load_str(source).expect("config")
    }

    #[tokio::test]
    async fn a_configuration_without_subscriptions_is_untouched() {
        let mut config = config_with(
            "schema = 6\n[[node]]\ntype = \"socks5\"\nserver = \"127.0.0.1\"\nport = 1080\n",
        );
        let before = config.node.len();
        let resolution = resolve_subscriptions_with(
            &mut config,
            std::path::Path::new("."),
            Duration::ZERO,
            SocketConfig::default(),
            &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
        )
        .await
        .unwrap()
        .reports;
        assert_eq!(config.node.len(), before);
        assert!(resolution.is_empty());
    }

    #[tokio::test]
    async fn a_failing_subscription_with_no_cache_contributes_nothing_and_says_so() {
        // Port 1 on loopback refuses instantly, so this test needs no network.
        let mut config = config_with(
            "schema = 6\n[[subscription]]\nname = \"dead\"\nurl = \"http://127.0.0.1:1/sub\"\n",
        );
        let directory =
            std::env::temp_dir().join(format!("daer-sub-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);

        let resolution = resolve_subscriptions_with(
            &mut config,
            &directory,
            Duration::from_millis(500),
            SocketConfig::default(),
            &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
        )
        .await
        .unwrap_err();
        assert!(config.node.is_empty());
        assert!(resolution.to_string().contains("dead"));
        assert!(resolution.to_string().contains("no cache"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_subscription_restores_from_cache_when_the_fetch_fails() {
        // The operational case that matters: the endpoint is down at restart.
        let directory = std::env::temp_dir().join(format!("daer-sub-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let cache = daer_outbound::subscription::Cache::new(cache_directory(&directory), "tag");
        cache
            .write(&snapshot(&[
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.4:8388#cached".to_owned()
            ]))
            .expect("writes");

        let mut config = config_with(
            "schema = 6\n[[subscription]]\nname = \"tag\"\nurl = \"http://127.0.0.1:1/sub\"\npersist = true\n",
        );
        let resolution = resolve_subscriptions_with(
            &mut config,
            &directory,
            Duration::from_millis(500),
            SocketConfig::default(),
            &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
        )
        .await
        .unwrap()
        .reports;

        assert_eq!(config.node.len(), 1, "the cache supplied the node");
        assert!(resolution[0].fallback.is_some());
        assert_eq!(resolution[0].accepted, 1);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn fetched_nodes_are_tagged_with_the_subscription() {
        // `sub(...)` filters use the subscription name,
        // so the importer must preserve provenance.
        let directory = std::env::temp_dir().join(format!("daer-sub-tags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let cache = daer_outbound::subscription::Cache::new(cache_directory(&directory), "mysub");
        cache
            .write(&snapshot(&[
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.4:8388#a".to_owned(),
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.5:8388#b".to_owned(),
            ]))
            .expect("writes");

        let mut config = config_with(
            "schema = 6\n[[subscription]]\nname = \"mysub\"\nurl = \"http://127.0.0.1:1/sub\"\npersist = true\ndetour = \"inner\"\n",
        );
        let _ = resolve_subscriptions_with(
            &mut config,
            &directory,
            Duration::from_millis(500),
            SocketConfig::default(),
            &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
        )
        .await
        .unwrap()
        .reports;

        assert_eq!(config.node.len(), 2);
        for node in &config.node {
            let tag = node.name.as_deref().expect("every fetched node is tagged");
            assert!(tag.starts_with("@mysub:"), "{tag}");
            assert_eq!(
                node.detour.as_deref(),
                Some("inner"),
                "a subscription-wide detour applies to every node it contributes"
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn fetched_nodes_are_slugified_and_deduplicated_in_subscription_namespace() {
        let directory = std::env::temp_dir().join(format!("daer-sub-slug-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let cache =
            daer_outbound::subscription::Cache::new(cache_directory(&directory), "superman");
        cache
            .write(&snapshot(&[
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.4:8388#US%20VIP%2001".to_owned(),
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.5:8388#US_VIP_01".to_owned(),
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.6:8388#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001%20%7C%20IPLC".to_owned(),
                "ss://YWVzLTI1Ni1nY206cA@1.2.3.7:8388".to_owned(),
            ]))
            .expect("writes");

        let mut config = config_with(
            "schema = 6\n[[subscription]]\nname = \"superman\"\nurl = \"http://127.0.0.1:1/sub\"\npersist = true\n",
        );
        let _ = resolve_subscriptions_with(
            &mut config,
            &directory,
            Duration::from_millis(500),
            SocketConfig::default(),
            &daer_outbound::DialerOptions::new(None, DEFAULT_TIMEOUT),
        )
        .await
        .unwrap()
        .reports;

        let names: Vec<&str> = config
            .node
            .iter()
            .map(|n| n.name.as_deref().unwrap_or_default())
            .collect();
        assert_eq!(
            names,
            vec![
                "@superman:us-vip-01",
                "@superman:us-vip-01-2",
                "@superman:香港-01-iplc",
                "@superman:node-4",
            ]
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_cache_lives_beside_the_configuration() {
        let directory = cache_directory(std::path::Path::new("/etc/daer"));
        assert_eq!(directory, std::path::Path::new("/etc/daer/persist.d"));
    }
}
