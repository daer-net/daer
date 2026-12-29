// SPDX-License-Identifier: AGPL-3.0-only

//! Compile subscription and inline membership before binding runtime dialers (ADR-0062).

use std::collections::{HashMap, HashSet};

use daer_config::Config;
use daer_outbound::{FilterSet, Property};
use daer_routing::RoutingError;

/// A resource pool keyed by name.
pub(crate) type ResourceMap = HashMap<String, GroupResource>;
/// A resource pool: membership only, including pools no election consumes.
#[derive(Debug, Clone)]
pub(crate) struct GroupResource {
    /// Node indices plus the filter annotation's latency offset.
    pub(crate) members: Vec<(usize, daer_config::TimeSpan)>,
}

#[derive(Debug)]
pub(crate) struct CandidatePool {
    pub(crate) members: Vec<(usize, daer_config::TimeSpan)>,
    pub(crate) input: String,
}

/// One ordered membership plan for loader validation, probing and runtime elections.
#[derive(Debug)]
pub(crate) struct CandidatePools {
    pub(crate) groups: ResourceMap,
    pub(crate) elections: HashMap<String, CandidatePool>,
}

impl CandidatePools {
    pub(crate) fn compile(config: &Config) -> Result<Self, RoutingError> {
        let mut node_by_name = HashMap::new();
        let properties: Vec<_> = config.node.iter().map(Property::from_node).collect();
        for (index, property) in properties.iter().enumerate() {
            if property.name.trim().is_empty() {
                return Err(RoutingError::new(format!(
                    "node at index {index} has no name; an election cannot reference it"
                )));
            }
            if node_by_name.insert(property.name.clone(), index).is_some() {
                return Err(RoutingError::new(format!(
                    "duplicate node name {:?}",
                    property.name
                )));
            }
        }

        let mut groups = HashMap::new();
        for group in &config.group {
            let filters = FilterSet::compile(
                &group
                    .filters
                    .iter()
                    .map(|filter| filter.functions.clone())
                    .collect::<Vec<_>>(),
                &group
                    .filters
                    .iter()
                    .map(|filter| filter.annotate.clone())
                    .collect::<Vec<_>>(),
            )
            .map_err(|error| RoutingError::new(format!("group {:?}: {error}", group.name)))?;

            let mut members = Vec::new();
            for (index, property) in properties.iter().enumerate() {
                let Some(annotation) = filters.matches(property) else {
                    continue;
                };
                members.push((index, annotation.add_latency));
            }
            groups.insert(group.name.clone(), GroupResource { members });
        }

        let mut elections = HashMap::new();
        let routed: HashSet<_> = std::iter::once(&config.routing.default)
            .chain(config.routing.rule.iter().map(|rule| &rule.action))
            .filter_map(daer_config::OutboundAction::election_name)
            .collect();
        for election in &config.election {
            let (members, input): (Vec<(usize, daer_config::TimeSpan)>, String) =
                if let Some(group_name) = &election.group {
                    let Some(group) = groups.get(group_name) else {
                        return Err(RoutingError::new(format!(
                            "election {:?} names unknown group {group_name:?}",
                            election.name
                        )));
                    };
                    (group.members.clone(), format!("group:{group_name}"))
                } else if let Some(node_name) = &election.node {
                    let Some(index) = node_by_name.get(node_name).copied() else {
                        return Err(RoutingError::new(format!(
                            "election {:?} names unknown node {node_name:?}",
                            election.name
                        )));
                    };
                    (
                        vec![(index, daer_config::TimeSpan::ZERO)],
                        format!("node:{node_name}"),
                    )
                } else {
                    return Err(RoutingError::new(format!(
                        "election {:?} has no group or node input",
                        election.name
                    )));
                };

            if members.is_empty() && routed.contains(election.name.as_str()) {
                return Err(RoutingError::new(format!(
                    "routed election {:?} has no selectable candidates",
                    election.name
                )));
            }
            elections.insert(election.name.clone(), CandidatePool { members, input });
        }
        Ok(Self { groups, elections })
    }

    pub(crate) fn indices(&self, election: &str) -> impl Iterator<Item = usize> + '_ {
        self.elections
            .get(election)
            .into_iter()
            .flat_map(|pool| pool.members.iter().map(|(index, _)| *index))
    }

    pub(crate) fn warnings(&self, config: &Config) -> Vec<String> {
        let mut warnings = Vec::new();
        for group in &config.group {
            if self.groups[&group.name].members.is_empty() {
                warnings.push(format!(
                    "group {:?} selects no node from the {} declared node(s)",
                    group.name,
                    config.node.len()
                ));
            }
        }
        for election in &config.election {
            if self.elections[&election.name].members.is_empty() {
                warnings.push(format!(
                    "unused election {:?} has no candidates",
                    election.name
                ));
            }
        }
        warnings
    }
}
