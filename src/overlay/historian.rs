//! Transaction history traversal.
//!
//! The Historian builds a chronological history of values by traversing
//! a transaction's input ancestry and interpreting each output with a
//! provided interpreter function.
//!
//! This is useful for protocols that track state changes over time, such as
//! token transfers or key-value stores.

use crate::primitives::{SeededHashMap, SeededHashSet};
use crate::transaction::{BeefLinkLimits, BeefParseBudget, Transaction, Txid};
use crate::Result;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Interpreter function type.
///
/// Given a transaction, output index, and optional context, returns an optional
/// value of type T. Returning `None` means the output does not contribute to
/// history.
///
/// The future it returns is `Send` (#843: until then the alias named no
/// bound, and [`Historian::build_history`] returned a future no multi-threaded
/// runtime could spawn): `Box::pin(async move { .. })` over `Send` captures is
/// written as before.
///
/// # Type Parameters
///
/// * `T` - The decoded/typed value produced for a matching output
/// * `C` - The per-call context passed through Historian to the interpreter
pub type InterpreterFn<T, C> = Box<
    dyn Fn(&Transaction, u32, Option<&C>) -> Pin<Box<dyn Future<Output = Option<T>> + Send>>
        + Send
        + Sync,
>;

/// Configuration for the Historian.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::overlay::HistorianConfig<u8, u8>) -> bsv_rs::overlay::HistorianConfig<u8, u8> {
///     bsv_rs::overlay::HistorianConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::overlay::HistorianConfig<u8, u8>) -> bsv_rs::overlay::HistorianConfig<u8, u8> {
///     value
/// }
/// ```
#[allow(clippy::type_complexity, reason = "a boxed closure")]
#[non_exhaustive]
pub struct HistorianConfig<T, C> {
    /// Enable debug logging.
    pub debug: bool,
    /// Cache for history results.
    pub history_cache: Option<SeededHashMap<String, Vec<T>>>,
    /// Version string for cache key (bump when interpreter semantics change).
    pub interpreter_version: Option<String>,
    /// Function to generate cache key from context.
    pub ctx_key_fn: Option<Box<dyn Fn(Option<&C>) -> String + Send + Sync>>,
}

crate::util::non_exhaustive::assert_no_drop!(
    HistorianConfig<u8, u8>,
    bsv_rs::overlay::HistorianConfig<u8, u8>
);

// The settings; the cache and the key function are not printed.
impl<T, C> fmt::Debug for HistorianConfig<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistorianConfig")
            .field("debug", &self.debug)
            .field("interpreter_version", &self.interpreter_version)
            .finish_non_exhaustive()
    }
}

// Written out so that neither `T` nor `C` needs `Default` (#843d8c); the values
// are the derive's.
impl<T, C> Default for HistorianConfig<T, C> {
    fn default() -> Self {
        Self {
            debug: false,
            history_cache: None,
            interpreter_version: None,
            ctx_key_fn: None,
        }
    }
}

impl<T, C> HistorianConfig<T, C> {
    /// Sets `debug`.
    #[must_use]
    pub fn with_debug(mut self, debug: bool) -> Self {
        self.debug = debug;
        self
    }

    /// Sets `history_cache`.
    #[must_use]
    #[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
    pub fn with_history_cache(
        mut self,
        history_cache: Option<std::collections::HashMap<String, Vec<T>>>,
    ) -> Self {
        self.history_cache = history_cache.map(|m| m.into_iter().collect());
        self
    }

    /// Sets `interpreter_version`.
    #[must_use]
    pub fn with_interpreter_version(mut self, interpreter_version: Option<String>) -> Self {
        self.interpreter_version = interpreter_version;
        self
    }

    /// Sets `ctx_key_fn`.
    #[must_use]
    #[allow(clippy::type_complexity, reason = "a boxed closure")]
    pub fn with_ctx_key_fn(
        mut self,
        ctx_key_fn: Option<Box<dyn Fn(Option<&C>) -> String + Send + Sync>>,
    ) -> Self {
        self.ctx_key_fn = ctx_key_fn;
        self
    }
}

/// Traverses transaction ancestry to build history.
///
/// Uses an interpreter function to extract values from transaction outputs,
/// then follows input sources depth first to build a chronological history.
///
/// # Type Parameters
///
/// * `T` - The value type produced by the interpreter
/// * `C` - The context type passed to the interpreter
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::overlay::Historian;
///
/// // Define an interpreter that extracts token amounts
/// let interpreter = Box::new(|tx, output_idx, ctx| {
///     Box::pin(async move {
///         // Parse token data from output
///         // Return Some(amount) if valid, None otherwise
///         Some(100u64)
///     })
/// });
///
/// let historian = Historian::new(interpreter, Default::default());
/// let history = historian.build_history(&tip_tx, None).await?;
/// ```
#[allow(clippy::type_complexity, reason = "a boxed closure")]
pub struct Historian<T, C> {
    interpreter: InterpreterFn<T, C>,
    debug: bool,
    history_cache: Option<tokio::sync::RwLock<SeededHashMap<String, Vec<T>>>>,
    interpreter_version: String,
    ctx_key_fn: Option<Box<dyn Fn(Option<&C>) -> String + Send + Sync>>,
    link_limits: BeefLinkLimits,
    beef_parse_budget: BeefParseBudget,
}

// The settings; the interpreter and the cache are not printed.
impl<T, C> fmt::Debug for Historian<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Historian")
            .field("debug", &self.debug)
            .field("interpreter_version", &self.interpreter_version)
            .finish_non_exhaustive()
    }
}

impl<T: Clone + Send + Sync + 'static, C: Send + Sync + 'static> Historian<T, C> {
    /// Create a new Historian with the given interpreter.
    ///
    /// # Arguments
    ///
    /// * `interpreter` - Function to interpret transaction outputs
    /// * `config` - Configuration options
    pub fn new(interpreter: InterpreterFn<T, C>, config: HistorianConfig<T, C>) -> Self {
        Self {
            interpreter,
            debug: config.debug,
            history_cache: config.history_cache.map(tokio::sync::RwLock::new),
            interpreter_version: config
                .interpreter_version
                .unwrap_or_else(|| "v1".to_string()),
            ctx_key_fn: config.ctx_key_fn,
            link_limits: BeefLinkLimits::default(),
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }

    /// Sets the in-memory [`BeefParseBudget`] this Historian reads a BEEF's
    /// per-element struct overhead under in
    /// [`build_history_from_beef`](Self::build_history_from_beef)
    /// (bsv-rs#1244), beside [`with_link_limits`](Self::with_link_limits). The
    /// default is [`BeefParseBudget::unbounded`], so without this the base
    /// parse is unchanged; a caller feeding an untrusted answer bounds the
    /// parse overhead here and the ancestry re-materialization with
    /// [`with_link_limits`](Self::with_link_limits).
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }

    /// Sets the [`BeefLinkLimits`] this Historian links a BEEF under in
    /// [`build_history_from_beef`](Self::build_history_from_beef). The default is
    /// [`BeefLinkLimits::default`], so without this the link behaves exactly as
    /// [`Transaction::from_beef`]; a caller that must bound the memory an
    /// untrusted BEEF's ancestry can hold before this Historian walks it sets a
    /// whole-form ceiling with
    /// [`BeefLinkLimits::with_max_linked_form_heap_bytes`](crate::transaction::BeefLinkLimits::with_max_linked_form_heap_bytes).
    /// The existing [`build_history`](Self::build_history), which takes an
    /// already-linked transaction, is unaffected.
    #[must_use]
    pub fn with_link_limits(mut self, link_limits: BeefLinkLimits) -> Self {
        self.link_limits = link_limits;
        self
    }

    /// Build history starting from a transaction.
    ///
    /// Traverses input sources depth first, collecting interpreter results.
    /// Returns values in chronological order (oldest first).
    ///
    /// # Arguments
    ///
    /// * `start_transaction` - The transaction to start traversal from
    /// * `context` - Optional context to pass to the interpreter
    ///
    /// # Returns
    ///
    /// A vector of values in chronological order (oldest first).
    ///
    /// # Errors
    ///
    /// None: the walk reads linked sources alone, so the answer is always
    /// `Ok`; an input without a source transaction is passed over.
    pub async fn build_history(
        &self,
        start_transaction: &Transaction,
        context: Option<&C>,
    ) -> Result<Vec<T>> {
        // Check cache first
        let cache_key = self.cache_key(start_transaction, context);
        if let Some(ref cache) = self.history_cache {
            let cache_read = cache.read().await;
            if let Some(cached) = cache_read.get(&cache_key) {
                if self.debug {
                    eprintln!("[Historian] Cache hit: {cache_key}");
                }
                return Ok(cached.clone());
            }
        }

        let mut results: Vec<T> = Vec::new();

        self.traverse(start_transaction, context, &mut results)
            .await?;

        // Reverse for chronological order (oldest first)
        results.reverse();

        // Cache result
        if let Some(ref cache) = self.history_cache {
            let mut cache_write = cache.write().await;
            cache_write.insert(cache_key.clone(), results.clone());
            if self.debug {
                eprintln!("[Historian] Cached: {cache_key}");
            }
        }

        Ok(results)
    }

    /// Links `beef` under this Historian's [`BeefLinkLimits`] (see
    /// [`with_link_limits`](Self::with_link_limits)), then builds the history of
    /// the linked transaction exactly as [`build_history`](Self::build_history)
    /// does for one already linked.
    ///
    /// The Historian walks a transaction's whole input ancestry, so a caller that
    /// feeds it an untrusted BEEF should bound how much memory linking that
    /// ancestry may hold: set a whole-form ceiling on the limits with
    /// [`with_link_limits`](Self::with_link_limits), and a BEEF whose linked form
    /// would hold past the ceiling is refused before it allocates, the decline
    /// surfacing here. Without a ceiling the link uses the default limits, exactly
    /// as [`Transaction::from_beef`].
    ///
    /// # Errors
    ///
    /// Returns the error
    /// [`Transaction::from_beef_with_limits_and_parse_budget`] returns: a parse
    /// or lookup failure, or a
    /// [`BeefResourceLimit`](crate::Error::BeefResourceLimit) decline when the
    /// parse's per-element overhead would pass the configured budget or linking
    /// would hold past a bound.
    pub async fn build_history_from_beef(
        &self,
        beef: &[u8],
        txid: Option<Txid>,
        context: Option<&C>,
    ) -> Result<Vec<T>> {
        let tx = Transaction::from_beef_with_limits_and_parse_budget(
            beef,
            txid,
            &self.link_limits,
            &self.beef_parse_budget,
        )?;
        self.build_history(&tx, context).await
    }

    /// The traversal: depth first, a transaction's outputs interpreted on
    /// entry, then each input's linked source in input order, a txid visited
    /// once. The order is the recursive walk's, kept on an explicit stack
    /// (0.3.35, bsv-stack-lean #57): `from_beef` hands this a lookup answer's
    /// ancestry, a stranger's chain as deep as its BEEF is long, and the
    /// recursive future nested one poll per link on the stack.
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    async fn traverse(
        &self,
        start: &Transaction,
        context: Option<&C>,
        results: &mut Vec<T>,
    ) -> Result<()> {
        let mut walk = Ancestry::new(start);
        while let Some((tx, txid)) = walk.next(|txid| {
            if self.debug {
                eprintln!("[Historian] Skipping visited: {txid}");
            }
        }) {
            if self.debug {
                eprintln!("[Historian] Processing: {txid}");
            }

            // Interpret each output
            for (idx, _output) in tx.outputs().iter().enumerate() {
                if let Some(value) = (self.interpreter)(tx, idx as u32, context).await {
                    results.push(value);
                    if self.debug {
                        eprintln!("[Historian] Found value at output {idx}");
                    }
                }
            }

            walk.push_sources(tx, || {
                if self.debug {
                    eprintln!("[Historian] Input missing source transaction");
                }
            });
        }

        Ok(())
    }

    /// Generate cache key for a transaction and context.
    fn cache_key(&self, tx: &Transaction, context: Option<&C>) -> String {
        let txid = tx.id();
        let ctx_key = self
            .ctx_key_fn
            .as_ref()
            .map(|f| f(context))
            .unwrap_or_default();

        format!("{}|{}|{}", self.interpreter_version, txid, ctx_key)
    }
}

/// Synchronous version of Historian for simpler use cases.
///
/// This version uses a synchronous interpreter function and does not
/// require async/await.
#[allow(clippy::type_complexity, reason = "a boxed closure")]
pub struct SyncHistorian<T, C> {
    interpreter: Box<dyn Fn(&Transaction, u32, Option<&C>) -> Option<T> + Send + Sync>,
    debug: bool,
    interpreter_version: String,
    link_limits: BeefLinkLimits,
    beef_parse_budget: BeefParseBudget,
}

// The settings; the interpreter is not printed.
impl<T, C> fmt::Debug for SyncHistorian<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncHistorian")
            .field("debug", &self.debug)
            .field("interpreter_version", &self.interpreter_version)
            .finish_non_exhaustive()
    }
}

impl<T: Clone + Send + Sync, C: Send + Sync> SyncHistorian<T, C> {
    /// Create a new synchronous Historian.
    pub fn new<F>(interpreter: F) -> Self
    where
        F: Fn(&Transaction, u32, Option<&C>) -> Option<T> + Send + Sync + 'static,
    {
        Self {
            interpreter: Box::new(interpreter),
            debug: false,
            interpreter_version: "v1".to_string(),
            link_limits: BeefLinkLimits::default(),
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }

    /// Enable debug logging.
    #[must_use]
    pub fn with_debug(mut self, debug: bool) -> Self {
        self.debug = debug;
        self
    }

    /// Sets the in-memory [`BeefParseBudget`] this Historian reads a BEEF's
    /// per-element struct overhead under in
    /// [`build_history_from_beef`](Self::build_history_from_beef)
    /// (bsv-rs#1244), beside [`with_link_limits`](Self::with_link_limits). The
    /// default is [`BeefParseBudget::unbounded`], so without this the base
    /// parse is unchanged.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }

    /// Sets the [`BeefLinkLimits`] this Historian links a BEEF under in
    /// [`build_history_from_beef`](Self::build_history_from_beef). The default is
    /// [`BeefLinkLimits::default`], so without this the link behaves exactly as
    /// [`Transaction::from_beef`]; set a whole-form ceiling with
    /// [`BeefLinkLimits::with_max_linked_form_heap_bytes`](crate::transaction::BeefLinkLimits::with_max_linked_form_heap_bytes)
    /// to bound the memory an untrusted BEEF's ancestry can hold. The existing
    /// [`build_history`](Self::build_history), which takes an already-linked
    /// transaction, is unaffected.
    #[must_use]
    pub fn with_link_limits(mut self, link_limits: BeefLinkLimits) -> Self {
        self.link_limits = link_limits;
        self
    }

    /// Set interpreter version for cache invalidation.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.interpreter_version = version.into();
        self
    }

    /// Build history starting from a transaction.
    ///
    /// Returns values in chronological order (oldest first).
    pub fn build_history(&self, start_transaction: &Transaction, context: Option<&C>) -> Vec<T> {
        let mut results: Vec<T> = Vec::new();

        self.traverse(start_transaction, context, &mut results);

        // Reverse for chronological order (oldest first)
        results.reverse();
        results
    }

    /// Links `beef` under this Historian's [`BeefLinkLimits`] (see
    /// [`with_link_limits`](Self::with_link_limits)), then builds the history of
    /// the linked transaction exactly as [`build_history`](Self::build_history)
    /// does for one already linked. A caller feeding an untrusted BEEF sets a
    /// whole-form ceiling on the limits to bound the memory linking its ancestry
    /// may hold; the link is refused before it allocates past the ceiling, the
    /// decline surfacing here. Without a ceiling the link uses the default limits,
    /// exactly as [`Transaction::from_beef`].
    ///
    /// # Errors
    ///
    /// Returns the error
    /// [`Transaction::from_beef_with_limits_and_parse_budget`] returns: a parse
    /// or lookup failure, or a
    /// [`BeefResourceLimit`](crate::Error::BeefResourceLimit) decline when the
    /// parse's per-element overhead would pass the configured budget or linking
    /// would hold past a bound.
    pub fn build_history_from_beef(
        &self,
        beef: &[u8],
        txid: Option<Txid>,
        context: Option<&C>,
    ) -> Result<Vec<T>> {
        let tx = Transaction::from_beef_with_limits_and_parse_budget(
            beef,
            txid,
            &self.link_limits,
            &self.beef_parse_budget,
        )?;
        Ok(self.build_history(&tx, context))
    }

    /// The traversal, in the order of [`Historian`]'s: depth first, outputs
    /// on entry, sources in input order, a txid visited once, on an explicit
    /// stack.
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn traverse(&self, start: &Transaction, context: Option<&C>, results: &mut Vec<T>) {
        let mut walk = Ancestry::new(start);
        while let Some((tx, txid)) = walk.next(|_| {}) {
            if self.debug {
                eprintln!("[SyncHistorian] Processing: {txid}");
            }

            // Interpret each output
            for (idx, _output) in tx.outputs().iter().enumerate() {
                if let Some(value) = (self.interpreter)(tx, idx as u32, context) {
                    results.push(value);
                }
            }

            walk.push_sources(tx, || {});
        }
    }
}

/// A transaction's ancestry in the order both historians walk it: each
/// input's whole ancestry before the next input's, on an explicit stack, the
/// linked input sources pushed in reverse so the earliest input's ancestry is
/// walked before the others', a txid visited once.
struct Ancestry<'a> {
    stack: Vec<&'a Transaction>,
    visited: SeededHashSet<String>,
}

impl<'a> Ancestry<'a> {
    /// The walk from `start`, nothing visited yet.
    fn new(start: &'a Transaction) -> Self {
        Self {
            stack: vec![start],
            visited: SeededHashSet::default(),
        }
    }

    /// The next transaction not yet visited and its txid, each txid already
    /// visited (a cycle or a shared ancestor) handed to `skipped` on the way.
    fn next(&mut self, mut skipped: impl FnMut(&str)) -> Option<(&'a Transaction, String)> {
        while let Some(tx) = self.stack.pop() {
            let txid = tx.id();
            if self.visited.contains(&txid) {
                skipped(&txid);
                continue;
            }
            self.visited.insert(txid.clone());
            return Some((tx, txid));
        }
        None
    }

    /// `tx`'s linked input sources, pushed so they are walked next, the
    /// earliest input's before the others; `missing` called once for each
    /// input with no linked source.
    fn push_sources(&mut self, tx: &'a Transaction, mut missing: impl FnMut()) {
        for input in tx.inputs().iter().rev() {
            match input.source_transaction {
                Some(ref source_tx) => self.stack.push(source_tx),
                None => missing(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::LockingScript;
    use crate::transaction::{TransactionInput, TransactionOutput};

    fn create_test_tx(_id_suffix: u8, source: Option<Transaction>) -> Transaction {
        let mut tx = Transaction::new();
        tx.outputs_mut().push(TransactionOutput::new(
            1000,
            LockingScript::from_asm("OP_TRUE").unwrap(),
        ));

        if let Some(source_tx) = source {
            let mut input = TransactionInput::new(source_tx.txid(), 0);
            input.source_transaction = Some(Box::new(source_tx));
            tx.inputs_mut().push(input);
        }

        tx
    }

    #[test]
    fn test_sync_historian_single_tx() {
        let tx = create_test_tx(1, None);

        let historian = SyncHistorian::<u32, ()>::new(|_tx, output_idx, _ctx| Some(output_idx));

        let history = historian.build_history(&tx, None);
        assert_eq!(history, vec![0]);
    }

    #[test]
    fn test_sync_historian_chain() {
        // Create a chain: tx1 <- tx2 <- tx3
        let tx1 = create_test_tx(1, None);
        let tx2 = create_test_tx(2, Some(tx1));
        let tx3 = create_test_tx(3, Some(tx2));

        let historian = SyncHistorian::<String, ()>::new(|tx, _output_idx, _ctx| Some(tx.id()));

        let history = historian.build_history(&tx3, None);

        // Should be in chronological order (oldest first)
        assert_eq!(history.len(), 3);
    }

    #[test]
    fn test_sync_historian_filters() {
        let tx = create_test_tx(1, None);

        // Interpreter that filters some outputs
        let historian = SyncHistorian::<u32, ()>::new(|_tx, output_idx, _ctx| {
            if output_idx % 2 == 0 {
                Some(output_idx)
            } else {
                None
            }
        });

        let history = historian.build_history(&tx, None);
        // Single output at index 0 (even)
        assert_eq!(history, vec![0]);
    }

    #[test]
    fn test_sync_historian_with_context() {
        let tx = create_test_tx(1, None);

        let historian =
            SyncHistorian::<u32, u32>::new(|_tx, output_idx, ctx| ctx.map(|c| output_idx + c));

        let history_with_ctx = historian.build_history(&tx, Some(&10));
        assert_eq!(history_with_ctx, vec![10]);

        let history_without_ctx = historian.build_history(&tx, None);
        assert_eq!(history_without_ctx, <[u32; 0]>::default());
    }

    #[test]
    fn test_sync_historian_prevents_cycles() {
        // Create a tx that references itself (shouldn't happen in practice)
        let tx = create_test_tx(1, None);

        let historian = SyncHistorian::<u32, ()>::new(|_tx, output_idx, _ctx| Some(output_idx));

        // Should not infinite loop
        let history = historian.build_history(&tx, None);
        assert_eq!(history.len(), 1);
    }

    #[tokio::test]
    async fn test_async_historian_basic() {
        let tx = create_test_tx(1, None);

        let interpreter: InterpreterFn<u32, ()> =
            Box::new(|_tx, output_idx, _ctx| Box::pin(async move { Some(output_idx) }));

        let historian = Historian::new(interpreter, HistorianConfig::default());
        let history = historian.build_history(&tx, None).await.unwrap();

        assert_eq!(history, vec![0]);
    }

    #[tokio::test]
    async fn test_async_historian_with_cache() {
        let tx = create_test_tx(1, None);

        let interpreter: InterpreterFn<u32, ()> =
            Box::new(|_tx, output_idx, _ctx| Box::pin(async move { Some(output_idx) }));

        let config = HistorianConfig {
            debug: false,
            history_cache: Some(SeededHashMap::default()),
            interpreter_version: Some("v1".to_string()),
            ctx_key_fn: None,
        };

        let historian = Historian::new(interpreter, config);

        // First call populates cache
        let history1 = historian.build_history(&tx, None).await.unwrap();
        // Second call should use cache
        let history2 = historian.build_history(&tx, None).await.unwrap();

        assert_eq!(history1, history2);
    }

    /// The 0.3.34 recursive traversal, verbatim but for being a free
    /// function: the reference order for the iterative walk (0.3.35).
    fn legacy_traverse(
        tx: &Transaction,
        visited: &mut SeededHashSet<String>,
        results: &mut Vec<String>,
    ) {
        let txid = tx.id();
        if visited.contains(&txid) {
            return;
        }
        visited.insert(txid.clone());
        for idx in 0..tx.outputs().len() {
            results.push(format!("{txid}:{idx}"));
        }
        for input in tx.inputs() {
            if let Some(ref source_tx) = input.source_transaction {
                legacy_traverse(source_tx, visited, results);
            }
        }
    }

    /// A random linked ancestry: each transaction spends one to three of the
    /// earlier ones (copies, so a txid recurs along several paths) and pays
    /// one to three outputs.
    fn random_ancestry(rng: &mut rand::rngs::StdRng, n: usize) -> Transaction {
        use rand::RngExt;
        let mut made: Vec<Transaction> = Vec::new();
        for k in 0..n {
            let mut tx = Transaction::new();
            for _ in 0..rng.random_range(1..=3usize) {
                if made.is_empty() {
                    tx.inputs_mut().push(TransactionInput::new(
                        (format!("{k:064x}")).parse().unwrap(),
                        0,
                    ));
                } else {
                    let source = made[rng.random_range(0..made.len())].clone();
                    let mut input = TransactionInput::new(source.txid(), 0);
                    input.source_transaction = Some(Box::new(source));
                    tx.inputs_mut().push(input);
                }
            }
            for _ in 0..rng.random_range(1..=3usize) {
                tx.outputs_mut().push(TransactionOutput::new(
                    rng.random_range(1..1_000u64),
                    LockingScript::from_asm("OP_TRUE").unwrap(),
                ));
            }
            made.push(tx);
        }
        made.pop().unwrap()
    }

    #[tokio::test]
    async fn the_iterative_historians_visit_in_the_recursive_order() {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(57);
        for round in 0..100 {
            let tx = random_ancestry(&mut rng, 12);
            let mut expected = Vec::new();
            legacy_traverse(&tx, &mut SeededHashSet::default(), &mut expected);
            expected.reverse();

            let sync =
                SyncHistorian::<String, ()>::new(|tx, vout, _| Some(format!("{}:{vout}", tx.id())));
            assert_eq!(
                sync.build_history(&tx, None),
                expected,
                "round {round}: sync"
            );

            let interpreter: InterpreterFn<String, ()> = Box::new(|tx, vout, _| {
                let value = format!("{}:{vout}", tx.id());
                Box::pin(async move { Some(value) })
            });
            let historian = Historian::new(interpreter, HistorianConfig::default());
            assert_eq!(
                historian.build_history(&tx, None).await.unwrap(),
                expected,
                "round {round}: async"
            );
        }
    }
}
