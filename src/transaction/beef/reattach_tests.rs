//! Unit tests: `from_beef` and `from_atomic_beef` return a transaction carrying its merkle path.
#![cfg(test)]

#[cfg(test)]
mod merkle_path_reattach_tests {
    //! `from_beef` / `from_atomic_beef` must return a transaction that carries
    //! its BUMP, matching the TypeScript `@bsv/sdk` reference
    //! (`Beef.findAtomicTransaction` -> `addInputProof`, which sets
    //! `current.merklePath = mp`).
    //!
    //! Before this fix both Rust entry points cloned the parsed transaction
    //! and dropped the proof, because bumps live in `Beef::bumps` and are
    //! referenced by `BeefTx::bump_index` rather than being stored inside the
    //! transaction. Every caller asking "is this mined?" got "no" forever.
    use crate::transaction::{MockChainTracker, Transaction};

    /// A BEEF carrying one proven transaction, produced by this crate's own
    /// writer so the test cannot drift from the wire format.
    fn proven_beef() -> (Vec<u8>, String) {
        // A minimal mined transaction with a merkle path attached.
        let raw = hex::decode(
            "0100000001b7994a0db2f373a29227e1d90da883c6ce1cb0dd2d6812e4558041ebbbcfa54\
             80000000000ffffffff0101000000000000001976a914000000000000000000000000000\
             000000000000088ac00000000",
        )
        .unwrap_or_default();
        let mut tx = Transaction::from_binary(&raw).expect("fixture tx must parse");
        let txid = tx.id();
        // Attach a real single-leaf merkle path for this txid.
        let mp = crate::transaction::MerklePath {
            block_height: 800_000,
            path: vec![vec![
                crate::transaction::merkle_path::MerklePathLeaf::new_txid(
                    0,
                    txid.clone().parse().unwrap(),
                ),
            ]],
        };
        tx.merkle_path = Some(mp);
        let beef = tx.to_beef(true).expect("fixture must serialize to BEEF");
        assert!(!beef.is_empty(), "fixture BEEF must be non-empty");
        (beef, txid)
    }

    #[test]
    fn from_beef_reattaches_the_merkle_path() {
        let (beef, txid) = proven_beef();
        let parsed = match Transaction::from_beef(&beef, Some(txid.parse().unwrap())) {
            Ok(t) => t,
            Err(e) => panic!("from_beef failed: {e}"),
        };
        assert!(
            parsed.merkle_path.is_some(),
            "from_beef must reattach the BUMP (ts-sdk addInputProof parity); \
             without it every caller reads 'unmined' forever"
        );
        assert_eq!(parsed.id(), txid);
    }

    #[test]
    fn from_beef_without_a_txid_also_reattaches() {
        let (beef, txid) = proven_beef();
        let parsed = match Transaction::from_beef(&beef, None) {
            Ok(t) => t,
            Err(e) => panic!("from_beef(None) failed: {e}"),
        };
        assert_eq!(parsed.id(), txid);
        assert!(
            parsed.merkle_path.is_some(),
            "the last-transaction path must attach the BUMP too"
        );
    }

    /// Two inputs of one spend sourcing the SAME unproven parent (a covenant
    /// head output plus that transaction's own change): the walk must link
    /// BOTH inputs fully, and `Transaction::verify` must then execute every
    /// script instead of failing on a bare clone. Found live on zanaadu beta
    /// (2026-09-08); the TS SDK never sees it because its inputs share one
    /// object by reference.
    #[tokio::test]
    async fn two_inputs_from_one_unproven_parent_are_both_linked() {
        use crate::primitives::PrivateKey;
        use crate::script::template::SignOutputs;
        use crate::script::templates::P2PKH;
        use crate::script::ScriptTemplate;
        use crate::transaction::{TransactionInput, TransactionOutput};

        let key = PrivateKey::random();
        let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
        // F (proven) -> M (unproven, two outputs) -> R spending M:0 AND M:1.
        let mut funding = Transaction::new();
        funding.inputs_mut().push(TransactionInput {
            source_txid: Some("aa".repeat(32).parse().unwrap()),
            source_output_index: 0,
            unlocking_script: Some(crate::script::UnlockingScript::from_script(
                crate::script::Script::new(),
            )),
            ..Default::default()
        });
        funding
            .outputs_mut()
            .push(TransactionOutput::new(100_000, lock.clone()));
        let funding_txid = funding.id();
        funding.merkle_path = Some(crate::transaction::MerklePath {
            block_height: 800_000,
            path: vec![vec![
                crate::transaction::merkle_path::MerklePathLeaf::new_txid(
                    0,
                    funding_txid.clone().parse().unwrap(),
                ),
            ]],
        });
        let mut middle = Transaction::new();
        middle
            .add_input_from_tx(funding, 0, P2PKH::unlock(&key, SignOutputs::All, false))
            .unwrap();
        middle
            .outputs_mut()
            .push(TransactionOutput::new(40_000, lock.clone()));
        middle
            .outputs_mut()
            .push(TransactionOutput::new(50_000, lock.clone()));
        middle.sign().await.unwrap();
        let mut subject = Transaction::new();
        subject
            .add_input_from_tx(
                middle.clone(),
                0,
                P2PKH::unlock(&key, SignOutputs::All, false),
            )
            .unwrap();
        subject
            .add_input_from_tx(
                middle.clone(),
                1,
                P2PKH::unlock(&key, SignOutputs::All, false),
            )
            .unwrap();
        subject
            .outputs_mut()
            .push(TransactionOutput::new(80_000, lock));
        subject.sign().await.unwrap();
        let beef = subject.to_beef(false).unwrap();
        let subject_txid = subject.id();

        let parsed = Transaction::from_beef(&beef, Some(subject_txid.parse().unwrap())).unwrap();
        // Every input carries the parent it spends, so its output (satoshis and
        // locking script) is right there...
        for (vin, input) in parsed.inputs().iter().enumerate() {
            let src = input
                .source_transaction
                .as_ref()
                .unwrap_or_else(|| panic!("input {vin} must carry its source"));
            assert_eq!(
                src.id(),
                middle.id(),
                "input {vin} must carry the parent it names"
            );
            assert!(
                src.outputs().len() > input.source_output_index as usize,
                "input {vin}: the parent must carry the output being spent"
            );
        }
        // ...but the ancestry BELOW that parent is linked exactly once: input 0
        // gets the fully linked copy, input 1 a bare stub. Linking both in full
        // is what made 0.3.21 exponential on a chain of such spends.
        let first = parsed.inputs()[0].source_transaction.as_ref().unwrap();
        let grand = first.inputs()[0]
            .source_transaction
            .as_ref()
            .expect("input 0: the first copy of the unproven parent is linked in full");
        assert!(
            grand.merkle_path.is_some(),
            "input 0: the proven grandparent must carry its merkle path"
        );
        let second = parsed.inputs()[1].source_transaction.as_ref().unwrap();
        assert!(
            second.inputs()[0].source_transaction.is_none(),
            "input 1 must get a BARE STUB of the parent, not a second full copy"
        );
        // Neither `verify` nor anything else may care which copy it reaches.
        assert!(
            matches!(
                parsed
                    .verify(&MockChainTracker::always_valid(800_100), None, None)
                    .await,
                Ok(true)
            ),
            "every input's script executes with its source found by txid"
        );
    }

    /// A DIAMOND CHAIN: every level spends both outputs of the previous
    /// unproven level, which is what an ordinary wallet change chain looks
    /// like. 0.3.21 linked every input by cloning the memoized parent, so each
    /// level carried two full copies of the level below it and 24 levels meant
    /// 2^24 subtrees: `from_beef` died on memory before verification started
    /// (found by the zanaadu overlay engine's regression suite, 2026-09-08).
    /// The linking must be linear in the BEEF and `verify` must still pass.
    ///
    /// Linear is held by a count, not a clock: the source objects the linked
    /// transaction holds, one full link per distinct parent plus one bare stub
    /// per repeat input, so a couple a level, never 2^level. The count is read
    /// at 12 levels before 24, so a linker that clones every input whole is
    /// refused at 12 (6,142 sources against a bound of 52) and never builds
    /// the 2^24 of the deeper chain.
    ///
    /// The test itself builds the BEEF by hand and signs each level against a
    /// SHALLOW copy of its parent, so the fixture stays linear too.
    #[tokio::test]
    async fn a_deep_diamond_chain_links_and_verifies_in_linear_time() {
        for levels in [12u32, 24] {
            let (beef, subject_txid) = diamond_chain_beef(levels, None).await;
            let parsed = Transaction::from_beef(&beef, Some(subject_txid.parse().unwrap()))
                .expect("a deep diamond of unproven spends must parse and link");
            let sources = count_linked_sources(&parsed);
            assert!(
                sources <= 4 * (levels as usize + 1),
                "the linked ancestry must be linear: {sources} source objects for {levels} levels"
            );
            assert!(
                sources >= levels as usize,
                "every level must still be reachable: {sources} source objects"
            );
            if levels < 24 {
                continue;
            }
            let verified = parsed
                .verify(&MockChainTracker::always_valid(800_100), None, None)
                .await;
            assert!(
                matches!(verified, Ok(true)),
                "a 24-deep diamond of valid unproven spends verifies: {verified:?}"
            );
            println!("24-deep diamond: {sources} source objects");
        }
    }

    /// The same chain with one byte of the signature flipped in a MIDDLE
    /// level: the by-txid walk must still reach that level and refuse it. A
    /// walk that stopped at the first bare stub, or that trusted a proof-less
    /// copy it could not descend, would let this through.
    #[tokio::test]
    async fn a_corrupted_signature_in_the_middle_of_the_chain_is_refused() {
        let (beef, subject_txid) = diamond_chain_beef(12, Some(6)).await;
        let parsed = Transaction::from_beef(&beef, Some(subject_txid.parse().unwrap()))
            .expect("the corrupted chain still parses and links");
        // The tip 100 blocks over the proofs' height (#817): the depth rule
        // of #734 is no second reason for the refusal, whatever the walk's
        // order.
        match parsed
            .verify(&MockChainTracker::always_valid(800_100), None, None)
            .await
        {
            Err(e) => assert!(
                e.to_string()
                    .contains("Script validation failed for input "),
                "the interpreter's own refusal must surface, got: {e}"
            ),
            Ok(v) => {
                panic!("a corrupted signature in the middle level must be refused, got Ok({v})")
            }
        }
    }

    /// The value rule the by-txid walk now carries: an unproven spend whose
    /// outputs pay out more than its inputs bring in is refused, even though
    /// every one of its scripts passes (TS `Transaction.verify`,
    /// `outputTotal > inputTotal`). Nothing else in the SDK checked it.
    #[tokio::test]
    async fn an_unproven_spend_creating_satoshis_is_refused() {
        use crate::primitives::PrivateKey;
        use crate::script::template::SignOutputs;
        use crate::script::templates::P2PKH;
        use crate::script::{Script, ScriptTemplate, UnlockingScript};
        use crate::transaction::{MerklePath, TransactionInput, TransactionOutput};

        let key = PrivateKey::random();
        let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
        let mut funding = Transaction::new();
        funding.inputs_mut().push(TransactionInput {
            source_txid: Some("aa".repeat(32).parse().unwrap()),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_script(Script::new())),
            ..Default::default()
        });
        funding
            .outputs_mut()
            .push(TransactionOutput::new(10_000, lock.clone()));
        let funding_txid = funding.id();
        funding.merkle_path = Some(MerklePath::from_coinbase_txid(
            funding_txid.parse().unwrap(),
            800_000,
        ));

        let mut spend = Transaction::new();
        spend
            .add_input_from_tx(funding, 0, P2PKH::unlock(&key, SignOutputs::All, false))
            .unwrap();
        // 10,000 sats in, 11,000 out: the signature is valid over exactly this.
        spend
            .outputs_mut()
            .push(TransactionOutput::new(11_000, lock));
        spend.sign().await.unwrap();
        let beef = spend.to_beef(false).unwrap();
        let subject_txid = spend.id();

        let parsed = Transaction::from_beef(&beef, Some(subject_txid.parse().unwrap())).unwrap();
        // The tip 100 blocks over the proof's height (#817), as above.
        let verified = parsed
            .verify(&MockChainTracker::always_valid(800_100), None, None)
            .await;
        assert!(
            matches!(verified, Ok(false)),
            "a spend that creates satoshis must be refused, got {verified:?}"
        );
    }

    /// Number of `source_transaction` objects reachable from `tx`.
    fn count_linked_sources(tx: &Transaction) -> usize {
        tx.inputs()
            .iter()
            .filter_map(|input| input.source_transaction.as_deref())
            .map(|src| 1 + count_linked_sources(src))
            .sum()
    }

    /// A `levels`-deep chain of unproven spends over one proven funding
    /// transaction, every level after the first spending BOTH outputs of the
    /// level below it, returned as `(beef, subject_txid)`.
    ///
    /// `corrupt_level`, when given, flips one byte inside the signature of
    /// that level's first input after signing it; the levels above it are
    /// then built over the corrupted transaction, so the chain stays
    /// structurally sound and only that one script fails.
    async fn diamond_chain_beef(levels: u32, corrupt_level: Option<u32>) -> (Vec<u8>, String) {
        use crate::primitives::PrivateKey;
        use crate::script::template::SignOutputs;
        use crate::script::templates::P2PKH;
        use crate::script::{Script, ScriptTemplate, UnlockingScript};
        use crate::transaction::{Beef, MerklePath, TransactionInput, TransactionOutput};

        /// A copy carrying no ancestry, so the fixture never materializes
        /// one; each dropped source named by its txid, so the copy's bytes
        /// are the transaction's (#843: until then a copied cache stood in
        /// for inputs whose fields wrote 32 zero bytes).
        fn shallow(tx: &Transaction) -> Transaction {
            let mut copy = tx.clone();
            for input in copy.inputs_mut().iter_mut() {
                if let Some(source) = input.source_transaction.take() {
                    input.source_txid.get_or_insert_with(|| source.txid());
                }
            }
            copy
        }

        let key = PrivateKey::random();
        let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();

        let mut funding = Transaction::new();
        funding.inputs_mut().push(TransactionInput {
            source_txid: Some("aa".repeat(32).parse().unwrap()),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_script(Script::new())),
            ..Default::default()
        });
        let mut sats: u64 = 4_000_000;
        funding
            .outputs_mut()
            .push(TransactionOutput::new(sats, lock.clone()));
        let funding_txid = funding.id();
        funding.merkle_path = Some(MerklePath::from_coinbase_txid(
            funding_txid.parse().unwrap(),
            800_000,
        ));

        let mut beef = Beef::new();
        let bump_index = beef.merge_bump(funding.merkle_path.clone().unwrap());
        beef.merge_raw_tx(funding.to_binary(), Some(bump_index))
            .expect("the bytes are one transaction");

        let mut prev = shallow(&funding);
        for level in 0..levels {
            let mut tx = Transaction::new();
            tx.add_input_from_tx(
                prev.clone(),
                0,
                P2PKH::unlock(&key, SignOutputs::All, false),
            )
            .unwrap();
            if level > 0 {
                tx.add_input_from_tx(
                    prev.clone(),
                    1,
                    P2PKH::unlock(&key, SignOutputs::All, false),
                )
                .unwrap();
            }
            sats -= 1_000; // a little less out than in: the value rule
            tx.outputs_mut()
                .push(TransactionOutput::new(sats / 2, lock.clone()));
            tx.outputs_mut()
                .push(TransactionOutput::new(sats - sats / 2, lock.clone()));
            tx.sign().await.unwrap();
            if corrupt_level == Some(level) {
                // [0x47/0x48 push][0x30 len][0x02 rlen][r...]: byte 10 is in r.
                let mut raw = tx.inputs()[0]
                    .unlocking_script
                    .as_ref()
                    .unwrap()
                    .to_binary();
                raw[10] ^= 0x01;
                tx.inputs_mut()[0].unlocking_script = Some(UnlockingScript::from_script(
                    Script::from_binary(&raw).unwrap(),
                ));
            }
            beef.merge_raw_tx(tx.to_binary(), None)
                .expect("the bytes are one transaction");
            prev = shallow(&tx);
        }

        let subject_txid = prev.id();
        assert_eq!(
            beef.txs().len(),
            levels as usize + 1,
            "the fixture BEEF holds the funding plus every level, each once"
        );
        (
            beef.to_binary().expect("the BEEF is writable"),
            subject_txid,
        )
    }
}
