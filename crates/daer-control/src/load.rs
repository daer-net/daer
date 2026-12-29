// SPDX-License-Identifier: AGPL-3.0-only

//! The one way to load a configuration for the data path (ADR-0006).
//!
//! # Why this exists as a function rather than as a step in the CLI
//!
//! `daer run` and `daer config validate` must read the **same** configuration. When they did
//! not, the daemon skipped subscription resolution while the diagnostic performed it, so
//! `daer route nodes` listed nodes the daemon had never heard of and `daer route explain`
//! confidently answered about a node pool that did not exist. A diagnostic that disagrees with
//! the thing it diagnoses is worse than no diagnostic.
//!
//! # The one async, fallible step
//!
//! Parsing is synchronous and total; resolving subscriptions is neither. A subscription failure
//! is a *warning* when a cache can supply the nodes and an error only when nothing can, which is
//! the same rule the fetch path uses: a body that cannot be read must never silently become an
//! empty node list, because "no nodes" and "could not read the nodes" lead an operator to
//! opposite conclusions.

use std::path::{Path, PathBuf};

use anyhow::Context;
use daer_config::toml_config::{self, Loaded};
use daer_outbound::SocketConfig;

use crate::candidates::CandidatePools;
use crate::decide::dialer_options;
use crate::rule_provider::{RuleProviderResolution, resolve_provider_list_with};
use crate::subscription::{
    DEFAULT_TIMEOUT as DEFAULT_LOAD_TIMEOUT, ResolvedSubscription, resolve_subscriptions_with,
};

/// A configuration with every subscription resolved, plus what to tell the operator.
#[derive(Debug)]
pub struct Resolved {
    /// The parsed and resolved configuration.
    pub config: daer_config::Config,
    pools: CandidatePools,
    /// Every file that contributed, entry first.
    pub files: Vec<PathBuf>,
    /// Warnings from the loader and from subscription resolution.
    pub warnings: Vec<String>,
    /// What the subscriptions produced, for a caller that wants to report it.
    pub subscriptions: Vec<ResolvedSubscription>,
    /// What the rule providers produced (ADR-0014).
    pub rule_providers: RuleProviderResolution,
}

impl Resolved {
    /// Configuration indices in election order, including the singleton form.
    pub fn candidate_indices(&self, election: &str) -> impl Iterator<Item = usize> + '_ {
        self.pools.indices(election)
    }

    /// The directory the configuration lives in, which is where assets and the subscription
    /// cache are looked for.
    #[must_use]
    pub fn directory(&self) -> PathBuf {
        self.files
            .first()
            .and_then(|path| path.parent())
            .filter(|parent| !parent.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }
}

/// Loads `path` and folds every `[[subscription]]` into the node pool.
///
/// # Errors
///
/// Returns a message when the file cannot be read or parsed, and when a subscription produced no
/// nodes *and* no cache could supply them. A subscription that fails while a cache exists is a
/// warning, because the alternative is taking a working proxy down over one unreachable URL.
pub async fn load_resolved(path: &Path) -> anyhow::Result<Resolved> {
    load_resolved_with_socket_config(path, DEFAULT_LOAD_TIMEOUT, SocketConfig::default()).await
}

/// Load with an explicit network timeout.
///
/// # Errors
///
/// Same as [`load_resolved`].
pub async fn load_resolved_with(
    path: &Path,
    timeout: std::time::Duration,
) -> anyhow::Result<Resolved> {
    load_resolved_with_socket_config(path, timeout, SocketConfig::default()).await
}

/// Loads a configuration with an explicit timeout and outbound socket policy.
///
/// The daemon uses this during a reload: the datapath is already attached, so a
/// subscription or HTTP rule-provider fetch that omitted `SO_MARK` would be captured by
/// daer's own transparent listener.
///
/// # Errors
///
/// Same as [`load_resolved`].
pub async fn load_resolved_with_socket_config(
    path: &Path,
    timeout: std::time::Duration,
    socket_config: SocketConfig,
) -> anyhow::Result<Resolved> {
    let mut warnings = Vec::new();
    let Loaded {
        files,
        config,
        warnings: loader_warnings,
        ..
    } = toml_config::load(path).with_context(|| format!("failed to load {}", path.display()))?;
    warnings.extend(loader_warnings);

    let directory = files
        .first()
        .and_then(|path| path.parent())
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut config = config;
    let options = dialer_options(&config, None)?;
    // Subscriptions mutate `config.node`; rule providers only read `config.rule_provider`.
    // Resolving both concurrently overlaps local DRB SHA-256/decode with network fetches.
    let provider_specs = config.rule_provider.clone();
    let (staged, rule_providers) = tokio::join!(
        resolve_subscriptions_with(
            &mut config,
            &directory,
            timeout,
            socket_config.clone(),
            &options,
        ),
        resolve_provider_list_with(&provider_specs, &directory, timeout, socket_config),
    );
    let staged = staged?;
    let subscriptions = staged.reports;
    warnings.extend(staged.warnings);
    for report in &subscriptions {
        daer_observe::info!(daer_observe::EventCode::SubscriptionSummary,
            summary = %report, nodes = report.accepted, "subscription resolved");
    }

    daer_config::validate::validate_chain_graph(&config).context("invalid configuration")?;

    let pools = CandidatePools::compile(&config)?;
    warnings.extend(pools.warnings(&config));
    // Imported standalone leaves already passed the transport constructor. Validate
    // every other node against its actual chain, even outside an election.
    let mut graph = daer_outbound::NodeGraph::new(&config.node, options)?;
    for (index, node) in config.node.iter().enumerate() {
        if node.subscription.is_none() || node.detour.is_some() {
            graph.build(index).map_err(|error| {
                daer_config::ConfigError::new(
                    "node",
                    format!(
                        "node {:?} cannot be selected by this build: {error}",
                        node.label()
                    ),
                )
            })?;
        }
    }

    if !rule_providers.providers.is_empty() {
        if rule_providers.all_usable() {
            daer_observe::info!(
                daer_observe::EventCode::ProviderSummary,
                summary = %rule_providers.describe(),
                "rule providers resolved"
            );
        } else {
            let failed = rule_providers.failed().len();
            let total = rule_providers.providers.len();
            anyhow::bail!(
                "{failed} of {total} rule provider(s) could not be loaded and no cache was \
                 available: {}",
                rule_providers.describe()
            );
        }
    }

    for (cache, snapshot) in staged.writes {
        if let Err(error) = cache.write(&snapshot) {
            warnings.push(error.to_string());
        }
    }
    Ok(Resolved {
        pools,
        config,
        files,
        warnings,
        subscriptions,
        rule_providers,
    })
}
