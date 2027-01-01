//! `impl Beef`: the constructors, BUMP and txid-only doors, the trim, validation, sort, readers.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{from_hex, Reader, SeededHashSet};
use crate::transaction::beef_stream::{
    atomic_unreached, display_hex, Kind, LastEntrySpend, LastEntryUndetermined,
};
use crate::transaction::beef_tx::{BeefTx, BEEF_V2};
use crate::transaction::merkle_path::{MerkleHash, MerklePath};
use crate::transaction::proof_ambiguity::{classify_proof_claim, ProofClaim};
use crate::transaction::transaction::Transaction;
use crate::transaction::txid::Txid;
use crate::Result;

use super::collect::AfterFrame;
use super::{dependency_order, in_memory, Beef, BeefValidationResult, SortResult};

impl Beef {
    /// Creates a new empty BEEF with V2 format.
    #[must_use]
    pub fn new() -> Self {
        Self::with_version(BEEF_V2)
    }

    /// Creates a new empty BEEF with the specified version.
    #[must_use]
    pub fn with_version(version: u32) -> Self {
        Self::of_rows(version, Vec::new(), Vec::new(), false)
    }

    /// Finds a `MerklePath` that contains the given txid at level 0: the LAST
    /// such BUMP when several hold it, as the reference's `findBump` answers
    /// from its index (`Beef.ts:570-585` at `ts-stack@edf6e03`, a `Map.set`
    /// over the BUMPs in order). Until #732 the earliest. A leaf holds
    /// its 32 bytes since #843 and is compared with the txid's, flagged as a
    /// txid or not (a text compared as held until then).
    ///
    /// The BUMP at [`find_bump_index`](Self::find_bump_index), the one rule
    /// for both (#101).
    pub fn find_bump(&self, txid: Txid) -> Option<&MerklePath> {
        self.bump_proving(txid)
    }

    /// Merges a `MerklePath` into this BEEF.
    ///
    /// Combines it into the first BUMP of the same block height and root that it
    /// agrees with, by the rule of [`MerklePath::combine`]; where there is none,
    /// appends it as a BUMP of its own. A pair whose union would not climb to
    /// their root is kept apart in the same way, as any other disagreement. The
    /// nodes held are the same whichever of two paths is merged first (#1863);
    /// the index follows the order. A path this BEEF holds already is never
    /// held twice.
    ///
    /// This door judges nothing: a path whose root does not compute is
    /// appended as given, and no tracker is asked whether its root is a
    /// block's. The merge does change what the BEEF says is proven: every held
    /// entry with no index whose txid the path holds at level 0 takes this
    /// path's index, so a path merged unchecked makes those entries read as
    /// proven until [`Beef::verify_valid`] judges them. A caller that takes the
    /// path from outside checks it before the merge, with
    /// [`MerklePath::verify`] (the root computed for the txid it claims, then
    /// asked of the chain tracker at the path's height, an offset-0 proof
    /// under 100 blocks deep not proven); the BEEF's own verdict on what it
    /// holds is [`Beef::verify_valid`]'s.
    ///
    /// # Returns
    ///
    /// The index of the merged bump.
    pub fn merge_bump(&mut self, bump: MerklePath) -> usize {
        // `#markMutated(false)` (`Beef.ts:690`): the bytes read are stale,
        // no sort is asked for (`push_bump`, `bump_mut` and `point_entry`
        // clear the wire mark and leave the sort mark).
        // Both roots are computed here, so a combine is refused only where
        // the two paths disagree (#1863), at an offset or in a union that does
        // not climb to the root: the held BUMP is then as it was, and the new
        // one is kept beside it, nothing given lost.
        // Where the new BUMP's root does not compute it is appended too,
        // where the reference's `#findOrInsertBump` throws `computeRoot`'s
        // error when a BUMP of its height is held (`Beef.ts:793-799`): a
        // stated row, the readers and `verify` judging the BUMP (#817).
        if let Ok(root) = bump.compute_root(None) {
            let same = |existing: &MerklePath| {
                existing.block_height == bump.block_height
                    && existing.compute_root(None).is_ok_and(|own| own == root)
            };
            for i in 0..self.bumps().len() {
                if !self.bumps().get(i).is_some_and(same) {
                    continue;
                }
                // A path the BEEF holds already is no second BUMP, whatever it proves.
                let joins = |held: &mut MerklePath| {
                    held.combine_verified(&bump, root).is_ok() || held.path == bump.path
                };
                if self.bump_mut(i).is_some_and(joins) {
                    self.update_bump_indices(i);
                    return i;
                }
            }
        }

        // Add as new bump
        let index = self.push_bump(bump);
        self.update_bump_indices(index);
        index
    }

    /// Gives each entry without an index the merged BUMP when its level 0
    /// holds the txid as any leaf, flagging the leaf `txid`, as the
    /// reference's `#mergeBumpEntry` and `#tryMarkTxProvenByBump` do
    /// (`ts-stack@edf6e03` `Beef.ts:774-786`, `:813-822`); see
    /// `try_to_validate_bump_index` for the strict match this was until #765.
    fn update_bump_indices(&mut self, bump_index: usize) {
        // The entries without an index as written, then each whose txid the
        // BUMP holds.
        let unproven: Vec<(usize, Txid)> = self
            .txs()
            .iter()
            .enumerate()
            .filter(|(_, tx)| tx.bump_index_as_written().is_none())
            .map(|(position, tx)| (position, tx.txid()))
            .collect();
        let Some(bump) = self.bump_mut(bump_index) else {
            return;
        };
        let proven: Vec<usize> = unproven
            .into_iter()
            .filter(|(_, txid)| bump.contains_and_mark(*txid))
            .map(|(position, _)| position)
            .collect();
        for position in proven {
            self.point_entry(position, Some(bump_index));
        }
    }

    /// Stores `tx` under `txid` with `bump_index`, else the last BUMP holding
    /// it, in the place of an entry of the txid: one entry, no walk
    /// (`merge_graph.rs`; `to_beef`'s collected ancestors).
    pub(super) fn push_transaction(
        &mut self,
        txid: Txid,
        tx: Transaction,
        bump: Option<usize>,
    ) -> usize {
        let idx = self.replace_or_append(BeefTx::from_tx(tx, bump).with_txid(txid));
        self.try_to_validate_bump_index(idx);
        self.mark_mutated();
        idx
    }

    /// Merges a txid-only entry into this BEEF; an entry already held under
    /// the txid is kept.
    ///
    /// The txid is a [`Txid`] since #843b (`beef.merge_txid_only(text.parse()?)`).
    /// Until then it was a text nothing checked, held as given: one that was
    /// not 64 hex digits was refused only when the BEEF was written, and one
    /// in upper case was a second entry beside the same transaction merged
    /// raw.
    #[allow(
        clippy::indexing_slicing,
        reason = "each position is the one `position` or `append_entry` gave for the entry"
    )]
    pub fn merge_txid_only(&mut self, txid: Txid) -> &BeefTx {
        if let Some(idx) = self.position(&txid) {
            return &self.txs()[idx];
        }

        let idx = self.append_entry(BeefTx::from_txid(txid));
        self.try_to_validate_bump_index(idx);
        self.mark_mutated();

        &self.txs()[idx]
    }

    /// Converts an existing transaction to txid-only format.
    ///
    /// This is used to trim known transactions from BEEF before returning to caller,
    /// reducing the BEEF size when the recipient already has the full transaction.
    ///
    /// Returns the modified `BeefTx` if found, None if txid not in BEEF.
    pub fn make_txid_only(&mut self, txid: Txid) -> Option<&BeefTx> {
        let idx = self.position(&txid)?;

        // If already txid-only, just return it
        if self.txs().get(idx)?.is_txid_only() {
            return self.txs().get(idx);
        }

        // Replace with txid-only version
        self.replace_entry(idx, BeefTx::from_txid(txid));
        // The BUMP index again, as the reference's `makeTxidOnly` (`Beef.ts:550-565`).
        self.try_to_validate_bump_index(idx);
        self.mark_mutated();

        self.txs().get(idx)
    }

    /// Gives a new entry without an index the LAST BUMP whose level 0 holds
    /// its txid as any leaf, flagging that leaf `txid` (its flag byte written
    /// `02` for `00`), as the reference's `#tryToValidateBumpIndex` does
    /// (`ts-stack@edf6e03` `Beef.ts:1329-1340`, the index a `Map.set` over
    /// every level-0 hash, `:576-585`, the leaf flagged at `:1334-1338`) and
    /// go-sdk@2ca481c's `bumpProves` reads (`beef.go:67-83`). A level-0 leaf
    /// is a txid of the BUMP's block whose path computes the same root, so
    /// the match claims no proof that is not there; BRC-74's `00` says no
    /// client txid, not unproven (`transactions/0074.md:75`). From v0.3.5
    /// (`ef98e246`) to #765 the match was strict (a flagged leaf only) on a
    /// `verify_valid` failure that left no shape; reversed by the decision
    /// of 2026-11-04 with the p25 sibling shape the witness, the strict
    /// rule's one recorded effect a refusal of a BEEF the reference links
    /// (`tests/beef_sibling_leaf_765.rs`).
    ///
    /// Answers whether it gave the entry an index (#101's `link_proof`).
    pub(super) fn try_to_validate_bump_index(&mut self, tx_idx: usize) -> bool {
        let Some(entry) = self.txs().get(tx_idx) else {
            return false;
        };
        if entry.bump_index_as_written().is_some() {
            return false;
        }
        let txid = entry.txid();
        // Found through the shared BUMPs (`contains` reads the leaf predicate
        // `contains_and_mark` reads) before any BUMP is lent: `bump_mut`
        // clears the as-read mark, so a search that finds none lends no BUMP
        // and leaves a BEEF read from bytes as read (#101's `link_proof`).
        let Some(i) = self.bumps().iter().rposition(|b| b.contains(txid)) else {
            return false;
        };
        let marked = self
            .bump_mut(i)
            .is_some_and(|bump| bump.contains_and_mark(txid));
        debug_assert!(marked, "contains and contains_and_mark read one predicate");
        self.point_entry(tx_idx, Some(i));
        true
    }

    /// Trims ancestor transactions that are no longer needed because their
    /// dependents now have merkle proofs (BUMPs).
    ///
    /// In BEEF, a transaction whose proof vouches (`BeefTx::proof_vouches`)
    /// is self-proving via its merkle path and does not require its ancestor
    /// transactions to also be present; a transaction of the length that
    /// collides with a merkle inner node (CVE-2017-12842) is judged unproven
    /// and keeps its sources. This method walks the dependency graph from tip
    /// transactions (those not spent by any other tx in the BEEF) and removes
    /// any transaction that is only reachable through vouching transactions.
    ///
    /// This is useful after upgrading previously-unproven transactions with
    /// newly-available merkle proofs, allowing their deep ancestor chains to
    /// be removed.
    pub fn trim_known_proven(&mut self) {
        let needed = self.needed_txids();

        // Nothing to trim
        if needed.len() == self.txs().len() {
            return;
        }

        // Remove unneeded transactions (the entries' door: order kept).
        self.retain_txs(|tx| needed.contains(&tx.txid()));

        // Clean up unused BUMPs; the rows re-point every entry (#843b: a
        // hand remap here until then). The index as written: a 64-byte
        // entry the ambiguous-length rule sets aside keeps its BUMP
        // (CVE-2017-12842).
        let used_bump_indices: SeededHashSet<usize> = self
            .txs()
            .iter()
            .filter_map(BeefTx::bump_index_as_written)
            .collect();

        if used_bump_indices.len() < self.bumps().len() {
            self.retain_bumps(|old_idx, _| used_bump_indices.contains(&old_idx));
        }

        self.mark_mutated();
    }

    /// The txids [`trim_known_proven`](Self::trim_known_proven) keeps: every
    /// txid reached from a tip (a txid no entry of this BEEF spends) through
    /// the inputs of the entries whose proof does not vouch. Each proven
    /// entry held raw is parsed on the way and keeps its parse
    /// (`keep_raw_parses`).
    fn needed_txids(&mut self) -> SeededHashSet<Txid> {
        use std::collections::VecDeque;

        let all_txids: SeededHashSet<Txid> = self.txs().iter().map(BeefTx::txid).collect();

        self.keep_raw_parses();

        // Find which txids are referenced as inputs by other txs in the BEEF.
        // Note: proven txs have empty input_txids (cleared by set_bump_index),
        // so we also parse their raw tx bytes to recover the full reference graph.
        let mut referenced_as_input: SeededHashSet<Txid> = SeededHashSet::default();
        for tx in self.txs() {
            let input_refs: Vec<Txid> = if tx.input_txids().is_empty() {
                in_memory::spent_txids(tx)
            } else {
                tx.input_txids().to_vec()
            };
            for input_txid in &input_refs {
                if all_txids.contains(input_txid) {
                    referenced_as_input.insert(*input_txid);
                }
            }
        }

        // Tip transactions: not referenced as an input by any other tx in the BEEF
        let tips: Vec<Txid> = all_txids
            .iter()
            .filter(|txid| !referenced_as_input.contains(*txid))
            .copied()
            .collect();

        // BFS from tips: mark needed txids, stop at proven txs
        let mut needed: SeededHashSet<Txid> = SeededHashSet::default();
        let mut queue: VecDeque<Txid> = VecDeque::from(tips);

        while let Some(txid) = queue.pop_front() {
            if !needed.insert(txid) {
                continue;
            }

            if let Some(tx) = self.find_txid(txid) {
                // A tx whose proof vouches is self-sufficient: its ancestors
                // are not needed. A 64-byte entry's proof does not vouch
                // (CVE-2017-12842, `proof_vouches`): it is judged as an
                // unproven transaction, so its input txids stay needed, like
                // any unproven tx's, and its source is not trimmed.
                if tx.proof_vouches() {
                    continue;
                }
                // Unproven — need its input txids too
                for input_txid in tx.input_txids() {
                    if all_txids.contains(input_txid) && !needed.contains(input_txid) {
                        queue.push_back(*input_txid);
                    }
                }
            }
        }
        needed
    }

    /// Parses each entry held raw with no input list (a proven one) and
    /// stores the parse beside its bytes, for
    /// [`trim_known_proven`](Self::trim_known_proven).
    fn keep_raw_parses(&mut self) {
        // An entry held raw with no input list (a proven one) is parsed here
        // and keeps its parse (a keeping parse of its own until #843b;
        // `BeefTx::parsed` since #817 is a reading that keeps nothing), so
        // `tx()` answers for it after a trim; the lookups that hand a
        // transaction back answer for it before a trim too (#817); the same
        // bytes, so nothing else moves.
        for position in 0..self.txs().len() {
            let Some(entry) = self.txs().get(position) else {
                break;
            };
            if entry.input_txids().is_empty() && entry.tx().is_none() {
                if let Some(Ok(tx)) = entry.raw_tx().map(Transaction::from_binary) {
                    drop(self.swap_parse(position, tx));
                }
            }
        }
    }

    /// Checks if this BEEF is structurally valid: <code>[verify_valid](Self::verify_valid).valid</code>.
    ///
    /// Does NOT verify merkle roots against a chain tracker.
    ///
    /// # Arguments
    ///
    /// * `allow_txid_only` - Decides nothing since 0.4.2: a txid-only entry
    ///   is valid when a BUMP of this BEEF proves its txid, and not otherwise
    ///   (see [`verify_structure`](Self::verify_structure)).
    pub fn is_valid(&mut self, allow_txid_only: bool) -> bool {
        self.verify_valid(allow_txid_only).valid
    }

    /// Validates the BEEF structure and returns roots to verify:
    /// [`verify_structure`](Self::verify_structure) without the kind.
    ///
    /// `allow_txid_only` decides nothing since 0.4.2. Through 0.4.1 it
    /// accepted every txid-only entry when true and refused every one when
    /// false; the streaming reader, and this, read each entry: valid when a
    /// BUMP of this BEEF proves its txid, [`Kind::StubNotProven`] otherwise
    /// (bsv-stack-lean NL-8 W5).
    ///
    /// This applies none of the node's mining checks and does not refuse a
    /// bundle that spends one non-coinbase coin by two inputs; the streaming
    /// reader does ([`SpendRefusal::OutputNotAvailable`](crate::transaction::beef_stream::SpendRefusal)),
    /// so a caller acting on this answer before a node's word keeps that
    /// cross-transaction check itself.
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub fn verify_valid(&mut self, allow_txid_only: bool) -> BeefValidationResult {
        let _ = allow_txid_only;
        match self.verify_structure() {
            Ok(roots) => BeefValidationResult { valid: true, roots },
            Err(_) => BeefValidationResult {
                valid: false,
                roots: std::collections::HashMap::new(),
            },
        }
    }

    /// The whole BEEF's structure on the streaming reader's rules: the roots
    /// to check against the headers by height, or the reader's [`Kind`] for
    /// what is wrong (the in-memory BEEF has no offsets to name).
    ///
    /// - Each BUMP's root is the reader's walk (`beef_stream`'s `bump_root`), once per BUMP
    ///   and linear in its leaves (0.4.2; at 0.4.1 the walk ran once per leaf,
    ///   NL-8 W1). A lone leaf is the block of one transaction only at offset
    ///   0; at any other offset it is [`Kind::MissingSibling`] (NL-8 W2). Two
    ///   BUMPs at one height with different roots: [`Kind::RootNotCarried`]
    ///   (the headers carry one root per height).
    /// - Then the entries in the order held when this is called, each judged
    ///   as the reader's fold judges an element, so the entry refused is the
    ///   one the reader refuses on the same bytes (bsv-rs#86): a raw
    ///   transaction with no input, [`Kind::NoInputs`] (0.4.1), or with an
    ///   input and no output, [`Kind::NoOutputs`] (0.4.3), which the parse
    ///   refuses and a BEEF built in memory can hold; a txid-only entry no
    ///   BUMP of this BEEF proves, [`Kind::StubNotProven`] (NL-8 W5); a BUMP
    ///   index that names no BUMP, or a BUMP that does not carry the txid,
    ///   [`Kind::BumpIndexNamesNoBump`], [`Kind::TxidNotInBump`].
    /// - Then the sort ([`sort_txs`](Self::sort_txs)), whose result decides
    ///   as `@bsv/sdk`'s `Beef.verifyValid` reads `sortTxs`' (`ts-stack@edf6e03`
    ///   `packages/sdk/src/transaction/Beef.ts:1065-1073`): an unproven
    ///   transaction an input of which names no entry of this BEEF
    ///   (`missing_inputs`, `with_missing_inputs`), or one whose inputs do
    ///   not reach proven entries (`not_valid`: a ring, or a parent that
    ///   does not), is [`Kind::InputNamesNoElement`]. Whatever the order on
    ///   the wire (bsv-rs#240): a child held ahead of its parent is valid, as
    ///   the reference reads it and as the stream reads it, holding the child
    ///   until the parent is in. From bsv-rs#86 to #240 an input that named an
    ///   entry held after it was refused here before the sort. The entries
    ///   are left sorted, proven ones leading, as they always were after this
    ///   call.
    /// - Atomic (NL-8 W4, BRC-95): the subject is a raw transaction of this
    ///   BEEF, else [`Kind::SubjectMissing`]; every other transaction or
    ///   txid-only entry is in the subject's dependency graph (reached from
    ///   the subject through the inputs of raw transactions), else
    ///   [`Kind::UnrelatedTransaction`]. Position is not judged (0.8.1): the
    ///   streaming reader's rule, the same predicate.
    ///
    /// A byte after the frame (NL-8 W3) is refused by [`from_binary`](Self::from_binary)
    /// before this runs.
    ///
    /// # Errors
    ///
    /// The [`Kind`] of the rule the BEEF breaks, as the list above gives each;
    /// the atomic rule is answered after every other passes.
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub fn verify_structure(
        &mut self,
    ) -> std::result::Result<std::collections::HashMap<u32, String>, Kind> {
        // The atomic rule is answered after the rest, where the reader's
        // `finish` answers it.
        let atomic = match self.atomic_txid {
            Some(subject) => self.atomic_rule(subject),
            None => Ok(()),
        };
        let roots = self.bump_roots()?;
        self.entries_as_folded()?;

        // The sort decides where the inputs lead, whatever the order held
        // (`Beef.ts:1065-1073` at `edf6e03`; bsv-rs#240).
        let sr = self.sort_txs();
        if !sr.missing_inputs.is_empty()
            || !sr.not_valid.is_empty()
            || !sr.with_missing_inputs.is_empty()
        {
            return Err(Kind::InputNamesNoElement);
        }

        atomic?;
        Ok(roots)
    }

    /// Each BUMP's root, by the streaming reader's walk: once per BUMP,
    /// linear in its leaves (0.4.2). At 0.4.1 each flagged leaf computed
    /// the root afresh, rebuilding every node it needed from level 0: a BUMP
    /// of 8,192 leaves gave no answer in 120 s (bsv-stack-lean NL-8 W1, #61).
    /// The leading BUMP's root at a height is the one the headers carry
    /// there; another root at that height is [`Kind::RootNotCarried`].
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    fn bump_roots(&self) -> std::result::Result<std::collections::HashMap<u32, String>, Kind> {
        let mut roots = std::collections::HashMap::new();
        for bump in self.bumps() {
            let root = display_hex(&in_memory::merkle_path_root(bump).map_err(|r| r.kind())?);
            match roots.get(&bump.block_height) {
                Some(existing) if *existing != root => return Err(Kind::RootNotCarried),
                Some(_) => {}
                None => {
                    roots.insert(bump.block_height, root);
                }
            }
        }
        Ok(roots)
    }

    /// The entries in the order held, each judged as the streaming reader's
    /// decoder and fold judge it, so the entry refused is the one the stream
    /// refuses earliest: a raw entry's content (the stream's
    /// `check_transaction`: an unproven coinbase, no input, no output, a
    /// value outside `MoneyRange`, a null or repeated outpoint), a txid-only
    /// entry no BUMP proves, a BUMP index that names no BUMP or a BUMP that
    /// does not carry the txid. Where an unproven transaction's inputs lead
    /// is the sort's to answer, after this pass, as the stream answers it
    /// for a transaction it holds at the end (bsv-rs#240).
    fn entries_as_folded(&self) -> std::result::Result<(), Kind> {
        // Every hash of each BUMP's level 0 is a txid that BUMP proves,
        // indexed once.
        let carried: SeededHashSet<(usize, MerkleHash)> = self
            .bumps()
            .iter()
            .enumerate()
            .flat_map(|(i, bump)| {
                bump.path
                    .first()
                    .into_iter()
                    .flatten()
                    .filter_map(move |l| l.hash().map(|h| (i, h)))
            })
            .collect();
        let proven: SeededHashSet<MerkleHash> = carried.iter().map(|(_, h)| *h).collect();
        for tx in self.txs() {
            // A raw entry's txid is a hash of its bytes: computed once, and
            // compared with a leaf's 32 bytes, flagged or not.
            let txid = MerkleHash::of_txid(tx.txid());
            let refused = if tx.is_txid_only() {
                (!proven.contains(&txid)).then_some(Kind::StubNotProven)
            } else {
                let claim = classify_proof_claim(
                    tx.bump_index_as_written(),
                    self.bumps().len(),
                    tx.serialized_len().unwrap_or(0),
                    |index| carried.contains(&(index, txid)),
                );
                // The content check reads the index the one shared rule gives:
                // a consistent claim of the colliding length is set aside
                // (CVE-2017-12842) and judged with no bump index, so a
                // coinbase-shaped set-aside entry is refused as an unproven
                // coinbase, exactly as the stream folds it; every other entry
                // keeps the as-written index the content check read before. The
                // content check stays ahead of the claim's consistency, as the
                // stream refuses a content fault ahead of the bump-index check.
                let content_index = match claim {
                    ProofClaim::SetAside => None,
                    _ => tx.bump_index_as_written().map(|i| i as u64),
                };
                let consistency = match claim {
                    ProofClaim::IndexOutOfRange => Some(Kind::BumpIndexNamesNoBump),
                    ProofClaim::NotCarried => Some(Kind::TxidNotInBump),
                    ProofClaim::Proven | ProofClaim::SetAside | ProofClaim::Unclaimed => None,
                };
                in_memory::content_refused(tx, content_index).or(consistency)
            };
            if let Some(kind) = refused {
                return Err(kind);
            }
        }
        Ok(())
    }

    /// The atomic rule on the subject's graph: the streaming reader's walk
    /// ([`atomic_unreached`]) over this BEEF's entries, whatever order they
    /// hold.
    fn atomic_rule(&self, subject: Txid) -> std::result::Result<(), Kind> {
        // The stream's tables key a txid by its wire bytes.
        let mut table = in_memory::atomic_table(self.txs());
        match atomic_unreached(subject.as_wire_bytes(), &mut table, &mut Vec::new())? {
            Some(_) => Err(Kind::UnrelatedTransaction),
            None => Ok(()),
        }
    }

    /// Sorts transactions by dependency order.
    ///
    /// The order is the one a repeated scan of the pending transactions
    /// produces (each scan accepts, in BEEF order, every transaction whose
    /// inputs are valid by then), but it is computed in one pass with a
    /// work list keyed by (scan, position) instead of rescanning: a chain
    /// written newest first made the rescan quadratic, 767.8 s for 128,000
    /// links (0.3.35, bsv-stack-lean #57). The reference sorts the same way
    /// (`@bsv/sdk` `Beef.#topoSort`, "preserve the legacy repeated-scan
    /// ordering without repeating scans").
    pub fn sort_txs(&mut self) -> SortResult {
        let (new_order, result) = {
            let inputs: Vec<&[Txid]> = self.txs().iter().map(BeefTx::input_txids).collect();
            dependency_order(self.txs(), &inputs)
        };

        // Move the transactions into the new order (every index is in exactly
        // one of the five lists; anything left over keeps its relative order
        // at the end, as before), through the rows' general door: the index
        // is emptied before the entries are lent and filled from the sorted
        // rows on the next lookup.
        let (txs, _) = self.rows_mut();
        let mut old: Vec<Option<BeefTx>> = std::mem::take(txs)
            .into_iter()
            .map(|mut tx| {
                // A 64-byte proven entry's proof does not vouch
                // (CVE-2017-12842, `proof_vouches`): it is judged as unproven.
                tx.set_valid(Some(tx.proof_vouches()));
                Some(tx)
            })
            .collect();
        *txs = new_order
            .iter()
            .filter_map(|&i| old.get_mut(i).and_then(Option::take))
            .collect();
        txs.extend(old.into_iter().flatten());

        // Sorted: written as held until a door changes a row.
        self.hold_order();

        result
    }

    /// Parses a BEEF from binary data: the streaming reader's decoder,
    /// collecting (`collect`, bsv-rs#86). One parser for both entry points:
    /// the bytes [`verify_stream`](crate::transaction::beef_stream::verify_stream)
    /// refuses as a frame or as an element, this refuses, with the stream's
    /// refusal in its words (`invalid BEEF at byte N: Reason`), the earliest
    /// of the reading. A BEEF whose bytes parse is returned whatever its
    /// structure; [`verify_structure`](Self::verify_structure) judges that.
    ///
    /// No count is bounded beyond what the bytes hold. The whole BEEF is
    /// held in memory: this is the reader for small bodies and for building.
    /// A door that reads a stranger's BEEF reads it with
    /// [`verify_stream`](crate::transaction::beef_stream::verify_stream), one element at a
    /// time.
    ///
    /// Since 0.4.2 a byte after the frame is refused, as the streaming reader
    /// refuses it: the error names its offset and `TrailingBytes`
    /// (bsv-stack-lean NL-8 W3). [`from_reader`](Self::from_reader) reads a
    /// BEEF out of a longer stream and leaves what follows to its caller.
    ///
    /// # Errors
    ///
    /// `Error::BeefError`, in the stream's words (`invalid BEEF at byte N:
    /// Reason`), for bytes the streaming reader refuses, a byte after the frame
    /// (`TrailingBytes`) among them.
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        Ok(Self::collect(bin, AfterFrame::Refuse)?.0)
    }

    /// Parses a BEEF from a hex string.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for text that is not hexadecimal; then what
    /// [`from_binary`](Self::from_binary) refuses.
    pub fn from_hex(hex: &str) -> Result<Self> {
        Self::from_binary(&from_hex(hex)?)
    }

    /// Parses a BEEF from a Reader: [`from_binary`](Self::from_binary) on
    /// the frame at the reader's position, the reader left after it. A
    /// refusal's offset counts from the frame's leading byte.
    ///
    /// # Errors
    ///
    /// `Error::BeefError`, as [`from_binary`](Self::from_binary) refuses the
    /// frame, but for bytes after it, which are left unread; the reader does
    /// not move.
    pub fn from_reader(reader: &mut Reader<'_>) -> Result<Self> {
        let (beef, used) = Self::collect(reader.clone().read_remaining(), AfterFrame::Leave)?;
        reader.read_bytes(used)?;
        Ok(beef)
    }

    /// Returns true if this is an Atomic BEEF.
    pub fn is_atomic(&self) -> bool {
        self.atomic_txid.is_some()
    }

    /// Whether an unproven entry of this BEEF spends its last full
    /// transaction written ([`LastEntrySpend`], bsv-rs#1296): the whole-buffer
    /// answer to the question the streaming readers answer at the stream's end
    /// ([`StreamVerifier::last_entry_spend`](crate::transaction::StreamVerifier::last_entry_spend)).
    ///
    /// Because the reader accepts a BEEF in any entry order (bsv-rs#240), the
    /// last entry is not guaranteed to be the dependency sink; this says
    /// whether it is. A [`LastEntrySpend::UnprovenSpender`] names the earliest
    /// spender in wire order; only an entry written in full without a BUMP
    /// index counts as a spender, as a proven entry carries no `input_txids`
    /// (see the type's documentation for the bounds this carries).
    ///
    /// The answer concerns the last full transaction written, the one a
    /// no-txid [`Transaction::from_beef`](crate::transaction::Transaction::from_beef)
    /// returns from a non-Atomic BEEF unless a txid-only entry is written after
    /// it (then `from_beef` targets that entry and refuses, and the answer is
    /// still about the last full transaction). When that transaction's txid is
    /// written before it, in full or as a txid alone, the answer is
    /// [`LastEntrySpend::NotDetermined`] with
    /// [`LastEntryUndetermined::RepeatedLastEntry`], as the streaming readers
    /// answer. If this BEEF's entries are not in the order read (a sort or an
    /// edit, e.g. by [`verify_valid`](Self::verify_valid), reorders them in
    /// place, or the BEEF was built in memory), the last-written transaction
    /// can no longer be told from the entry list and the answer is
    /// [`LastEntryUndetermined::NotInWireOrder`]. Read it on a BEEF in the
    /// order read, before a sort, or use the streaming reader.
    ///
    /// On an Atomic BEEF the answer still concerns the last full transaction
    /// written, not the subject the header names; read the subject's spenders
    /// by naming it.
    #[must_use]
    pub fn last_entry_spend(&self) -> LastEntrySpend {
        if !self.wire_order() {
            return LastEntrySpend::NotDetermined {
                reason: LastEntryUndetermined::NotInWireOrder,
            };
        }
        let txs = self.txs();
        let last = txs.iter().rposition(|t| t.tx().is_some());
        let Some((earlier, [last, ..])) = last.and_then(|at| txs.split_at_checked(at)) else {
            return LastEntrySpend::NoTransaction;
        };
        let id = last.txid();
        // A last-written txid written before it, raw or txid-only: the
        // streaming reader cannot tell whether a spender folded against the
        // earlier entry, so both readers answer `NotDetermined` rather than
        // guess (bsv-rs#1296). A txid-only entry written after it is no repeat.
        if earlier.iter().any(|t| t.txid() == id) {
            return LastEntrySpend::NotDetermined {
                reason: LastEntryUndetermined::RepeatedLastEntry,
            };
        }
        match self.txs().iter().find(|t| t.input_txids().contains(&id)) {
            Some(spender) => LastEntrySpend::UnprovenSpender { by: spender.txid() },
            None => LastEntrySpend::NoUnprovenSpender,
        }
    }

    /// Returns a shallow clone of this BEEF.
    #[must_use]
    pub fn clone_shallow(&self) -> Self {
        // Every row and field, as `Clone` copies them (`beef/rows.rs`).
        self.clone()
    }

    /// A summary of this BEEF in `Beef.toLogString`'s text (`Beef.ts:1698-1733`
    /// at `ts-stack@edf6e03`; until #603 `BUMPs`, no list separators and no
    /// txids list for a BUMP that flags none).
    pub fn to_log_string(&mut self) -> String {
        let valid = self.is_valid(false);
        let mut log = format!(
            "BEEF with {} BUMPS and {} Transactions, isValid {}\n",
            self.bumps().len(),
            self.txs().len(),
            valid
        );
        let listed = |txids: &[Txid]| {
            let lines: Vec<String> = txids.iter().map(|t| format!("      '{t}'")).collect();
            lines.join(",\n")
        };
        for (i, bump) in self.bumps().iter().enumerate() {
            log.push_str(&format!("  BUMP {i}\n    block: {}\n", bump.block_height));
            log.push_str(&format!("    txids: [\n{}\n    ]\n", listed(&bump.txids())));
        }
        for (i, tx) in self.txs().iter().enumerate() {
            log.push_str(&format!("  TX {}\n    txid: {}\n", i, tx.txid()));
            if let Some(bump_idx) = tx.bump_index_as_written() {
                log.push_str(&format!("    bumpIndex: {bump_idx}\n"));
            }
            if tx.is_txid_only() {
                log.push_str("    txidOnly\n");
            } else {
                let length = tx.raw_tx().map_or(0, <[u8]>::len);
                log.push_str(&format!("    rawTx length={length}\n"));
            }
            if !tx.input_txids().is_empty() {
                log.push_str(&format!(
                    "    inputs: [\n{}\n    ]\n",
                    listed(tx.input_txids())
                ));
            }
        }
        log
    }
}
