//! SHIP topic broadcaster.
//!
//! Broadcasts transactions to overlay topics via SHIP (Submit Hierarchical
//! Information Protocol).

use crate::overlay::{
    facilitators::{HttpsOverlayBroadcastFacilitator, OverlayBroadcastFacilitator},
    host_reputation_tracker::get_overlay_host_reputation_tracker,
    lookup_resolver::LookupResolver,
    types::{
        HostResponse, LookupQuestion, NetworkPreset, Steak, TaggedBEEF, MAX_SHIP_QUERY_TIMEOUT_MS,
    },
};
use crate::primitives::{SeededHashMap, SeededHashSet};
use crate::transaction::{
    BeefParseBudget, BroadcastFailure, BroadcastResponse, BroadcastResult, BroadcastStatus,
    Broadcaster, Transaction,
};
use crate::Result;
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Instant;

mod cache; // the interested hosts cached five minutes, one discovery in flight (#815)
pub(crate) mod discovery; // the discovery's admission and the endpoint's origin (#804)
mod off_chain; // a transaction's off-chain values, bytes or a refusal (#815)
mod requirements; // the acknowledgment requirements as the reference has them
mod steak; // a host's STEAK judged as the reference's `validateSTEAK` (#815)

/// Judges a host's STEAK for a submission to `topics` as the broadcaster
/// judges every facilitator's answer.
///
/// It is the reference's public
/// `validateSTEAK(value, topics)` (`ts-stack@57c5f130`
/// `packages/sdk/src/overlay-tools/SHIPBroadcaster.ts:239-276`; #1070), for
/// a caller that uses an [`OverlayBroadcastFacilitator`]
/// directly and applies the same check to what `send` returns: more than
/// 64 topics `SHIP response contains too many topics.`, a topic not among
/// `topics` `SHIP response acknowledged an unexpected topic.`, an index
/// list of more than 4096 or repeating an index `SHIP <list> is invalid.`,
/// each [`Error::OverlayError`](crate::Error::OverlayError) in those words.
/// The empty STEAK passes here, as there (the broadcaster refuses it on its
/// own, `Steak has no topics.`). The typed [`Steak`] holds no value that is
/// no record, no instruction field other than the three and no index that
/// is not a `u32`, the three other refusals of the reference's function:
/// the HTTPS facilitator judges those on the host's JSON before it builds a
/// `Steak`.
///
/// # Errors
///
/// The refusal met earliest, as above; of several bad topics the one named
/// is the [`Steak`]'s `HashMap` order's, unspecified, where the reference
/// names the earliest in its object's order (the refusal itself is the same).
///
/// ```
/// use bsv_rs::overlay::{validate_steak, AdmittanceInstructions, Steak};
///
/// let mut steak = Steak::default();
/// steak.insert("tm_a".to_string(), AdmittanceInstructions::default());
/// assert!(validate_steak(&steak, &["tm_a".to_string()]).is_ok());
/// assert_eq!(
///     validate_steak(&steak, &["tm_b".to_string()]).unwrap_err().to_string(),
///     "overlay error: SHIP response acknowledged an unexpected topic."
/// );
/// ```
pub fn validate_steak(steak: &Steak, topics: &[String]) -> Result<()> {
    let sent: SeededHashSet<String> = topics.iter().cloned().collect();
    steak::validate_steak(steak, &sent).map_err(crate::Error::OverlayError)
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::overlay::RequireAck;
/// Acknowledgment requirement for broadcast success.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum RequireAck {
    /// No acknowledgment required.
    #[default]
    None,
    /// Acknowledgment from any host.
    Any,
    /// Acknowledgment from specific hosts.
    Some(Vec<String>),
    /// Acknowledgment from all hosts.
    All,
}
}

/// Configuration for the topic broadcaster.
///
/// A record that grows (the reference's has six optional members,
/// `SHIPBroadcaster.ts:62-85` at `ts-stack@edf6e03`, and its constructor
/// takes `config = {}`), so it is `#[non_exhaustive]` (#843d8b): build it
/// with [`Default`] and the `with_` setters, naming only what differs; the
/// fields stay public, so assignment on a `default()` compiles too, and a
/// pattern over it ends in `..`.
///
/// ```
/// use bsv_rs::overlay::{NetworkPreset, RequireAck, TopicBroadcasterConfig};
///
/// let config = TopicBroadcasterConfig::default()
///     .with_network_preset(NetworkPreset::Local)
///     .with_require_ack_from_any_host(RequireAck::Any);
/// assert_eq!(config.network_preset, NetworkPreset::Local);
/// assert!(config.resolver.is_none());
/// ```
///
/// No struct expression builds one outside the crate, a functional update
/// that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::overlay::TopicBroadcasterConfig) -> bsv_rs::overlay::TopicBroadcasterConfig {
///     bsv_rs::overlay::TopicBroadcasterConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::overlay::TopicBroadcasterConfig) -> bsv_rs::overlay::TopicBroadcasterConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct TopicBroadcasterConfig {
    /// Network preset.
    pub network_preset: NetworkPreset,
    /// Custom broadcast facilitator.
    pub facilitator: Option<Arc<dyn OverlayBroadcastFacilitator>>,
    /// Custom lookup resolver.
    pub resolver: Option<Arc<LookupResolver>>,
    /// Required acknowledgment from all hosts for these topics.
    ///
    /// - `All`: All topics must be acknowledged by all hosts
    /// - `Any`: At least one topic must be acknowledged by each host
    /// - `Some(topics)`: Specified topics must be acknowledged by all hosts
    /// - `None`: No requirement
    ///
    /// Every interested host is judged, a host that failed as one that
    /// acknowledged nothing (`SHIPBroadcaster.ts:511-512`). A list naming a
    /// topic outside the broadcast's refuses [`TopicBroadcaster::new`]
    /// (`:182-193`), as it does in the two fields below.
    pub require_ack_from_all_hosts: RequireAck,
    /// Required acknowledgment from any host for these topics.
    ///
    /// - `All`: All topics must be acknowledged by at least one host (default,
    ///   the reference's `'all'`, `SHIPBroadcaster.ts:436`)
    /// - `Any`: At least one topic must be acknowledged by at least one host
    /// - `Some(topics)`: One host must acknowledge every specified topic
    ///   (the reference's list reads `require: 'all'`, `SHIPBroadcaster.ts:584`)
    /// - `None`: No requirement
    pub require_ack_from_any_host: RequireAck,
    /// Specific host requirements.
    ///
    /// Map of host URL to required acknowledgment for that host. At most 32
    /// entries; each key is read as the reference's `shipEndpoint` reads it
    /// (`https:`, or `http:` under [`NetworkPreset::Local`], no credentials,
    /// query, fragment or path) and held as its origin, the form the
    /// discovery admits a host in; a key that is no such URL, or a second
    /// key of one origin, refuses [`TopicBroadcaster::new`] (#804).
    pub require_ack_from_specific_hosts: SeededHashMap<String, RequireAck>,
    /// The in-memory parse budget applied when a discovered output's BEEF is
    /// read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a
    /// read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    TopicBroadcasterConfig,
    bsv_rs::overlay::TopicBroadcasterConfig
);

impl Default for TopicBroadcasterConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            facilitator: None,
            resolver: None,
            require_ack_from_all_hosts: RequireAck::None,
            require_ack_from_any_host: RequireAck::All,
            require_ack_from_specific_hosts: SeededHashMap::default(),
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl TopicBroadcasterConfig {
    /// Sets the network preset.
    #[must_use]
    pub fn with_network_preset(mut self, value: NetworkPreset) -> Self {
        self.network_preset = value;
        self
    }

    /// Sets the custom broadcast facilitator.
    #[must_use]
    pub fn with_facilitator(mut self, value: Option<Arc<dyn OverlayBroadcastFacilitator>>) -> Self {
        self.facilitator = value;
        self
    }

    /// Sets the custom lookup resolver.
    #[must_use]
    pub fn with_resolver(mut self, value: Option<Arc<LookupResolver>>) -> Self {
        self.resolver = value;
        self
    }

    /// Sets the acknowledgment required from all hosts.
    #[must_use]
    pub fn with_require_ack_from_all_hosts(mut self, value: RequireAck) -> Self {
        self.require_ack_from_all_hosts = value;
        self
    }

    /// Sets the acknowledgment required from any host.
    #[must_use]
    pub fn with_require_ack_from_any_host(mut self, value: RequireAck) -> Self {
        self.require_ack_from_any_host = value;
        self
    }

    /// Sets the acknowledgment required from specific hosts.
    #[must_use]
    pub fn with_require_ack_from_specific_hosts(
        mut self,
        value: impl IntoIterator<Item = (String, RequireAck)>,
    ) -> Self {
        self.require_ack_from_specific_hosts = value.into_iter().collect();
        self
    }

    /// Sets the in-memory parse budget for a discovered output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

/// Broadcasts transactions to SHIP overlay topics.
///
/// Implements the `Broadcaster` trait for integration with the transaction
/// module's broadcasting infrastructure.
pub struct TopicBroadcaster {
    topics: Vec<String>,
    facilitator: Arc<dyn OverlayBroadcastFacilitator>,
    resolver: Arc<LookupResolver>,
    require_ack_from_all_hosts: RequireAck,
    require_ack_from_any_host: RequireAck,
    require_ack_from_specific_hosts: SeededHashMap<String, RequireAck>,
    network_preset: NetworkPreset,
    interested_hosts: cache::InterestedHostsCache,
    /// The in-memory parse budget applied to a discovered output's BEEF
    /// (bsv-rs#1244), the configuration's; `unbounded` by default.
    beef_parse_budget: BeefParseBudget,
}

/// The caller's resolver, or the preset's own built with the configured parse
/// budget (bsv-rs#1390), so the broadcaster's own resolver reads run under the
/// broadcast's budget, not an unbounded default.
fn resolver_for(config: &TopicBroadcasterConfig) -> Arc<LookupResolver> {
    (config.resolver.clone()).unwrap_or_else(|| {
        let budget = config.beef_parse_budget.clone();
        Arc::new(LookupResolver::for_preset(config.network_preset, budget))
    })
}

impl TopicBroadcaster {
    /// Create a new broadcaster for the given topics.
    ///
    /// # Arguments
    ///
    /// * `topics` - List of topics to broadcast to: one to 64 unique
    ///   canonical names, each matching the reference's
    ///   `^(?=.{1,256}$)tm_[a-z0-9]+(?:_[a-z0-9]+)*$` (`SHIPBroadcaster.ts:156-179`,
    ///   `:420`, #815; the head's `OverlayNames.ts:16` since #1077, so a
    ///   BRC-207 per-asset name such as `tm_color_<txid>_<vout>` is taken),
    ///   else refused in the reference's words.
    /// * `config` - Configuration options
    ///
    /// # Errors
    ///
    /// `Error::OverlayError` in the reference's words if topics are invalid or the
    /// specific-host requirements are refused as the reference's
    /// constructor refuses them (`SHIPBroadcaster.ts:195-219`, #804): more
    /// than 32 hosts, a host that is no endpoint origin, two hosts of one
    /// origin; or a requirement's topic list (all hosts, any host, each
    /// specific host) is refused as `snapshotAcknowledgmentRequirement`
    /// refuses it (`:182-193`): more than 64 topics, one not a unique
    /// canonical `tm_` name, or one outside `topics`
    /// (`<label> may only reference topics included in this broadcast.`).
    pub fn new(topics: Vec<String>, config: TopicBroadcasterConfig) -> Result<Self> {
        // The broadcast topics as the reference reads them
        // (`canonicalTopics(topics, 'Broadcast topics')`,
        // `SHIPBroadcaster.ts:420`, `:156-179`, #815): one to 64 unique
        // canonical `tm_` names, ahead of the requirements.
        requirements::canonical_topics(&topics, "Broadcast topics", false)?;

        // Built while `config` is whole, so the broadcaster's own resolver
        // reads run under the configured parse budget (bsv-rs#1390).
        let resolver = resolver_for(&config);

        // The all-host and any-host requirements' topic lists, as the
        // reference snapshots them (`SHIPBroadcaster.ts:430-439`,
        // `snapshotAcknowledgmentRequirement`, `:182-193`): nothing is sent
        // under a requirement naming a topic outside the broadcast's.
        requirements::snapshot(
            &config.require_ack_from_all_hosts,
            &topics,
            "All-host acknowledgment requirement",
        )?;
        requirements::snapshot(
            &config.require_ack_from_any_host,
            &topics,
            "Any-host acknowledgment requirement",
        )?;

        // Each key its endpoint's origin, as the reference snapshots them
        // (`SHIPBroadcaster.ts:195-219`, under `allowHTTP` for the local
        // preset alone, `:426`; #804), each requirement's topics checked
        // after its key (`:212-216`)
        let require_ack_from_specific_hosts = discovery::specific_hosts(
            config.require_ack_from_specific_hosts,
            config.network_preset.allow_http(),
            |origin, requirement| {
                requirements::snapshot(
                    requirement,
                    &topics,
                    &format!("Acknowledgment requirement for {origin}"),
                )
            },
        )?;

        let facilitator = config.facilitator.unwrap_or_else(|| {
            Arc::new(HttpsOverlayBroadcastFacilitator::new(
                config.network_preset.allow_http(),
            ))
        });

        Ok(Self {
            topics,
            facilitator,
            resolver,
            require_ack_from_all_hosts: config.require_ack_from_all_hosts,
            require_ack_from_any_host: config.require_ack_from_any_host,
            require_ack_from_specific_hosts,
            network_preset: config.network_preset,
            interested_hosts: cache::InterestedHostsCache::new(),
            beef_parse_budget: config.beef_parse_budget,
        })
    }

    /// Broadcast a transaction to all interested hosts.
    ///
    /// The transaction's `metadata["OffChainValues"]`, when present, is an array of integers from 0
    /// to 255 and travels with the BEEF; any other value fails the broadcast before the BEEF is
    /// written and before any host is asked, code `ERR_OFF_CHAIN_VALUES`, in the reference's words
    /// (`Transaction off-chain values must be a dense byte array.`, `SHIPBroadcaster.ts:456-463` at
    /// `ts-stack@edf6e03`, where it is a thrown `TypeError`; #815: such a value was dropped and the
    /// transaction sent without it until then). A transaction no BEEF writer writes fails as
    /// `ERR_BEEF_SERIALIZATION`, its description the reference's sentence less its full stop, then
    /// `: ` and the writer's error (stated: the reference's sentence ends at `format.`,
    /// `:467-469`).
    ///
    /// # Errors
    ///
    /// A `BroadcastFailure` whose `code` names the step: `ERR_OFF_CHAIN_VALUES` or
    /// `ERR_BEEF_SERIALIZATION` before any host is asked, `ERR_HOST_DISCOVERY` when the SHIP
    /// discovery fails, `ERR_NO_HOSTS_INTERESTED` when it finds no host, `ERR_ALL_HOSTS_REJECTED`
    /// when no host takes the transaction, and `ERR_REQUIRE_ACK_FROM_ALL_HOSTS_FAILED`,
    /// `ERR_REQUIRE_ACK_FROM_ANY_HOST_FAILED` or `ERR_REQUIRE_ACK_FROM_SPECIFIC_HOSTS_FAILED` when
    /// the acknowledgment requirement it names is not met.
    pub async fn broadcast_tx(&self, tx: &Transaction) -> BroadcastResult {
        let tagged = self.tagged_submission(tx)?;

        // Find interested hosts
        let interested_hosts =
            self.find_interested_hosts()
                .await
                .map_err(|e| BroadcastFailure {
                    status: BroadcastStatus::Error,
                    code: "ERR_HOST_DISCOVERY".into(),
                    txid: Some(tx.txid()),
                    description: e.to_string(),
                    more: None,
                })?;

        if interested_hosts.is_empty() {
            return Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: "ERR_NO_HOSTS_INTERESTED".into(),
                txid: Some(tx.txid()),
                description: format!(
                    "No {} hosts are interested in receiving this transaction.",
                    self.network_preset_str()
                ),
                more: None,
            });
        }

        // Broadcast to all interested hosts in parallel
        let reputation_tracker = get_overlay_host_reputation_tracker();

        let futures: Vec<_> = interested_hosts
            .iter()
            .map(|(host, host_topics)| {
                let host = host.clone();
                let facilitator = self.facilitator.clone();
                let tagged = TaggedBEEF {
                    beef: tagged.beef.clone(),
                    topics: host_topics.iter().cloned().collect(),
                    off_chain_values: tagged.off_chain_values.clone(),
                };

                let sent = host_topics.clone();
                async move {
                    let start = Instant::now();
                    let result = facilitator.send(&host, &tagged).await;
                    #[allow(clippy::cast_possible_truncation, reason = "elapsed millis fit u64")]
                    let elapsed = start.elapsed().as_millis() as u64;
                    (host, sent, result, elapsed)
                }
            })
            .collect();

        let results = futures::future::join_all(futures).await;

        self.settle_broadcast(tx, &interested_hosts, reputation_tracker, results)
    }

    /// The BEEF a broadcast sends with its topics and off-chain values, or
    /// the failure `broadcast_tx` answers for a transaction it cannot send.
    fn tagged_submission(
        &self,
        tx: &Transaction,
    ) -> std::result::Result<TaggedBEEF, BroadcastFailure> {
        // The off-chain values, judged ahead of the BEEF as the reference
        // judges them (`SHIPBroadcaster.ts:456-463` before `:464-470`).
        let off_chain_values =
            off_chain::read(tx.metadata.get("OffChainValues")).map_err(|()| BroadcastFailure {
                status: BroadcastStatus::Error,
                code: off_chain::CODE.into(),
                txid: Some(tx.txid()),
                description: off_chain::REFUSAL.into(),
                more: None,
            })?;

        // Serialize to BEEF
        let beef = tx.to_beef(true).map_err(|e| BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "ERR_BEEF_SERIALIZATION".into(),
            txid: Some(tx.txid()),
            description: format!(
                "Transactions sent via SHIP to Overlay Services must be serializable to BEEF format: {e}"
            ),
            more: None,
        })?;

        let tagged = TaggedBEEF {
            beef,
            topics: self.topics.clone(),
            off_chain_values,
        };
        Ok(tagged)
    }

    /// The answer of `broadcast_tx` once every interested host has answered:
    /// each host's answer judged, then the success count and the
    /// acknowledgment requirements.
    fn settle_broadcast(
        &self,
        tx: &Transaction,
        interested_hosts: &SeededHashMap<String, SeededHashSet<String>>,
        reputation_tracker: &crate::overlay::host_reputation_tracker::HostReputationTracker,
        results: Vec<(String, SeededHashSet<String>, Result<Steak>, u64)>,
    ) -> BroadcastResult {
        let (host_responses, host_acks) = Self::judged_hosts(reputation_tracker, results);

        // Check if any host succeeded
        let success_count = host_responses.iter().filter(|r| r.success).count();
        if success_count == 0 {
            return Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: "ERR_ALL_HOSTS_REJECTED".into(),
                txid: Some(tx.txid()),
                description: format!(
                    "All {} topical hosts have rejected the transaction.",
                    self.network_preset_str()
                ),
                more: None,
            });
        }

        // Every interested host seeded with an empty set, so a host that
        // failed acknowledged nothing (`SHIPBroadcaster.ts:511-512`); then
        // the three checks in the reference's order and codes (`:538-546`)
        let host_acks = requirements::seeded(interested_hosts.keys(), host_acks);
        if let Err(failure) = self.check_acknowledgments(&host_acks) {
            return Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: failure.code().into(),
                txid: Some(tx.txid()),
                description: failure.description().into(),
                more: None,
            });
        }

        Ok(BroadcastResponse {
            status: BroadcastStatus::Success,
            txid: tx.txid(),
            message: format!(
                "Sent to {} Overlay Services {}.",
                success_count,
                if success_count == 1 { "host" } else { "hosts" }
            ),
            competing_txs: None,
            tx_status: None,
            arc_status: None,
        })
    }

    /// Each host's answer recorded in the reputation tracker and judged:
    /// the hosts' responses, and the topics each host acknowledged.
    fn judged_hosts(
        reputation_tracker: &crate::overlay::host_reputation_tracker::HostReputationTracker,
        results: Vec<(String, SeededHashSet<String>, Result<Steak>, u64)>,
    ) -> (
        Vec<HostResponse>,
        SeededHashMap<String, SeededHashSet<String>>,
    ) {
        // Collect responses
        let mut host_responses: Vec<HostResponse> = Vec::new();
        let mut host_acks: SeededHashMap<String, SeededHashSet<String>> = SeededHashMap::default();

        for (host, sent, result, elapsed) in results {
            match result {
                Ok(steak) => {
                    reputation_tracker.record_success(&host, elapsed);

                    // The STEAK judged as the reference judges it, over the
                    // topics sent to this host (`SHIPBroadcaster.ts:486-496`,
                    // `validateSTEAK`, `:240-269`, #815): the empty one or a
                    // refused one fails the host. Its acknowledgments and
                    // its success are read from the judged value alone
                    match steak::judge(steak, &sent) {
                        Ok(taken) => {
                            host_acks.insert(host.clone(), taken.acknowledged());
                            host_responses.push(HostResponse::success(host, taken.into_steak()));
                        }
                        Err(words) => host_responses.push(HostResponse::failure(host, words)),
                    }
                }
                Err(e) => {
                    reputation_tracker.record_failure(&host, Some(&e.to_string()));
                    host_responses.push(HostResponse::failure(host, e.to_string()));
                }
            }
        }

        (host_responses, host_acks)
    }

    /// Find hosts interested in the configured topics.
    ///
    /// Returns a map of host URL to the set of topics that host is interested in.
    ///
    /// The `ls_ship` answer is read as the reference's `#fetchInterestedHosts` reads it
    /// (`ts-stack@edf6e03` `SHIPBroadcaster.ts:725-789`, #804): an answer that is no output list,
    /// or carries more than 256 outputs, is refused (`SHIP answer is not a bounded output list.`);
    /// an output is skipped when its BEEF is empty or over 16 MiB, its `txid` hint is not 64 hex
    /// digits or, lower-cased, not its BEEF's subject, the answer's BEEF passes 64 MiB at or before
    /// it, its selected output does not carry exactly 1 satoshi, its advertisement does not
    /// authenticate as SHIP for one of our topics, or the advertised domain is no `https:` origin;
    /// a host is keyed by that origin, and at most 32 are admitted.
    ///
    /// The answer is kept five minutes and one discovery runs at a time, as the reference's
    /// `findInterestedHosts` keeps it (`:700-718`, #815): a broadcaster reused within five minutes
    /// of a discovery does not see a host advertised since. A failed discovery is not kept; a
    /// caller waiting on it then asks for itself.
    ///
    /// # Errors
    ///
    /// The lookup's errors as they came; `Error::OverlayError` (`SHIP answer is not a bounded
    /// output list.`) for an answer that is no output list or holds more than 256.
    pub async fn find_interested_hosts(
        &self,
    ) -> Result<SeededHashMap<String, SeededHashSet<String>>> {
        // Handle local preset
        if self.network_preset == NetworkPreset::Local {
            let mut result = SeededHashMap::default();
            result.insert(
                "http://localhost:8080".to_string(),
                self.topics.iter().cloned().collect(),
            );
            return Ok(result);
        }

        // The answer kept five minutes and one discovery in flight, as the
        // reference's `findInterestedHosts` keeps it
        // (`SHIPBroadcaster.ts:700-718`, #815)
        self.interested_hosts
            .get_or_fetch(|| self.fetch_interested_hosts())
            .await
    }

    /// The parse budget the broadcaster's SHIP discovery reads under
    /// (bsv-rs#1390), for the in-crate holders that build an internal
    /// broadcaster to observe that their configuration's budget reached it.
    /// Its one caller is the global key-value store's test, so it is compiled
    /// where that test is.
    #[cfg(all(test, feature = "kvstore"))]
    pub(crate) fn beef_parse_budget(&self) -> &BeefParseBudget {
        &self.beef_parse_budget
    }

    /// `#fetchInterestedHosts` (`SHIPBroadcaster.ts:725-789`): the `ls_ship`
    /// lookup, read by `discovery::interested_hosts`.
    async fn fetch_interested_hosts(&self) -> Result<SeededHashMap<String, SeededHashSet<String>>> {
        // Query for hosts interested in our topics via SHIP lookup
        let question = LookupQuestion::new("ls_ship", serde_json::json!({ "topics": self.topics }));

        let answer = self
            .resolver
            .query(&question, Some(MAX_SHIP_QUERY_TIMEOUT_MS))
            .await?;

        // Admitted as the reference's `#fetchInterestedHosts` admits them
        // (`SHIPBroadcaster.ts:737-786`, #804; the authentication, `:775`,
        // since #544)
        discovery::interested_hosts(&self.topics, answer, &self.beef_parse_budget)
    }

    fn network_preset_str(&self) -> &'static str {
        match self.network_preset {
            NetworkPreset::Mainnet => "mainnet",
            NetworkPreset::Testnet => "testnet",
            NetworkPreset::Local => "local",
        }
    }
}

#[async_trait]
impl Broadcaster for TopicBroadcaster {
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        self.broadcast_tx(tx).await
    }

    async fn broadcast_many(&self, txs: Vec<Transaction>) -> Vec<BroadcastResult> {
        // Broadcast each transaction sequentially
        // Could be parallelized if needed
        let mut results = Vec::with_capacity(txs.len());
        for tx in &txs {
            results.push(self.broadcast_tx(tx).await);
        }
        results
    }
}

/// Alias for backward compatibility with TypeScript SDK naming.
pub type SHIPBroadcaster = TopicBroadcaster;

/// Alias for alternate naming.
pub type SHIPCast = TopicBroadcaster;

#[cfg(test)]
mod tests {
    use super::*;

    /// A broadcaster given no resolver builds one under its configuration's
    /// parse budget (bsv-rs#1390), so that resolver's own reads and its
    /// default facilitator run under it. That resolver asks the preset's
    /// hosts, so no hermetic discovery reaches it; the budget it holds is
    /// compared by `Debug`. RED if `resolver_for` passes an unbounded budget.
    #[test]
    fn a_broadcasters_own_resolver_takes_its_configured_parse_budget_1390() {
        let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
        let resolver =
            resolver_for(&TopicBroadcasterConfig::default().with_beef_parse_budget(low.clone()));
        assert_eq!(
            format!("{:?}", resolver.beef_parse_budget()),
            format!("{low:?}"),
            "the configured budget reaches the broadcaster's own resolver"
        );
    }

    #[test]
    fn test_topic_validation() {
        let result = TopicBroadcaster::new(
            vec!["tm_valid".to_string()],
            TopicBroadcasterConfig::default(),
        );
        assert!(result.is_ok());

        let result = TopicBroadcaster::new(
            vec!["invalid_topic".to_string()],
            TopicBroadcasterConfig::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_topics_rejected() {
        let result = TopicBroadcaster::new(vec![], TopicBroadcasterConfig::default());
        match result {
            Err(e) => assert_eq!(
                e.to_string(),
                "overlay error: Broadcast topics must be a bounded array of canonical topic names."
            ),
            Ok(_) => panic!("Expected error for empty topics"),
        }
    }

    #[test]
    fn test_require_ack_default() {
        let config = TopicBroadcasterConfig::default();
        assert!(matches!(
            config.require_ack_from_all_hosts,
            RequireAck::None
        ));
        assert!(matches!(config.require_ack_from_any_host, RequireAck::All));
    }

    #[test]
    fn test_check_all_hosts_requirement() {
        let broadcaster = TopicBroadcaster::new(
            vec!["tm_test".to_string()],
            TopicBroadcasterConfig {
                require_ack_from_all_hosts: RequireAck::All,
                ..Default::default()
            },
        )
        .unwrap();

        // All hosts acknowledge
        let mut host_acks = SeededHashMap::default();
        host_acks.insert(
            "host1".to_string(),
            vec!["tm_test".to_string()].into_iter().collect(),
        );
        host_acks.insert(
            "host2".to_string(),
            vec!["tm_test".to_string()].into_iter().collect(),
        );

        assert!(broadcaster.check_all_hosts_requirement(&host_acks).is_ok());

        // One host doesn't acknowledge
        let mut host_acks = SeededHashMap::default();
        host_acks.insert(
            "host1".to_string(),
            vec!["tm_test".to_string()].into_iter().collect(),
        );
        host_acks.insert("host2".to_string(), SeededHashSet::default());

        assert!(broadcaster.check_all_hosts_requirement(&host_acks).is_err());
    }

    #[test]
    fn test_check_any_host_requirement() {
        let broadcaster = TopicBroadcaster::new(
            vec!["tm_test".to_string()],
            TopicBroadcasterConfig {
                require_ack_from_any_host: RequireAck::Any,
                ..Default::default()
            },
        )
        .unwrap();

        // At least one host acknowledges
        let mut host_acks = SeededHashMap::default();
        host_acks.insert(
            "host1".to_string(),
            vec!["tm_test".to_string()].into_iter().collect(),
        );
        host_acks.insert("host2".to_string(), SeededHashSet::default());

        assert!(broadcaster.check_any_host_requirement(&host_acks).is_ok());

        // No host acknowledges
        let mut host_acks = SeededHashMap::default();
        host_acks.insert("host1".to_string(), SeededHashSet::default());
        host_acks.insert("host2".to_string(), SeededHashSet::default());

        assert!(broadcaster.check_any_host_requirement(&host_acks).is_err());
    }

    #[test]
    fn the_broadcaster_stays_send_and_sync_815() {
        fn send_sync<T: Send + Sync>() {}
        send_sync::<TopicBroadcaster>();
    }

    #[test]
    fn test_aliases() {
        // Ensure type aliases compile
        let _: fn(Vec<String>, TopicBroadcasterConfig) -> Result<SHIPBroadcaster> =
            SHIPBroadcaster::new;
        let _: fn(Vec<String>, TopicBroadcasterConfig) -> Result<SHIPCast> = SHIPCast::new;
    }
}
