//! `Transaction`'s unit tests: the input builders, and the BEEF subject door.

use super::tests_core::tests::TEST_TX_HEX;
use super::*;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::Txid;

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================
    // Tests for add_input_from_tx, add_input_from, add_inputs_from_utxos
    // =========================================================

    /// Helper: create a dummy ScriptTemplateUnlock for testing.
    fn dummy_template() -> crate::script::ScriptTemplateUnlock {
        crate::script::ScriptTemplateUnlock::new(
            |_ctx| Ok(UnlockingScript::from_hex("00").unwrap()),
            || 1,
        )
    }

    #[test]
    fn test_add_input_from_tx() {
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let expected_txid = source_tx.id();
        let expected_satoshis = source_tx.outputs()[0].satoshis.unwrap();

        let mut tx = Transaction::new();
        tx.add_input_from_tx(source_tx, 0, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs().len(), 1);
        assert!(tx.inputs()[0].has_source_transaction());
        assert_eq!(tx.inputs()[0].get_source_txid().unwrap(), expected_txid);
        assert_eq!(tx.inputs()[0].source_output_index, 0);
        assert_eq!(tx.inputs()[0].source_satoshis().unwrap(), expected_satoshis);
    }

    #[test]
    fn test_add_input_from() {
        let prev_txid =
            Txid::from_hex("a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458")
                .unwrap();
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
        let satoshis = 50_000u64;

        let mut tx = Transaction::new();
        tx.add_input_from(prev_txid, 0, &locking_script, satoshis, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs().len(), 1);
        assert_eq!(tx.inputs()[0].get_source_txid().unwrap(), prev_txid);
        assert_eq!(tx.inputs()[0].source_output_index, 0);
        assert_eq!(tx.inputs()[0].source_satoshis().unwrap(), satoshis);
        assert_eq!(
            tx.inputs()[0].source_locking_script().unwrap().to_hex(),
            locking_script.to_hex()
        );
    }

    #[test]
    fn test_add_input_from_with_nonzero_vout() {
        let prev_txid =
            Txid::from_hex("a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458")
                .unwrap();
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
        let satoshis = 75_000u64;

        let mut tx = Transaction::new();
        tx.add_input_from(prev_txid, 3, &locking_script, satoshis, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs().len(), 1);
        assert_eq!(tx.inputs()[0].source_output_index, 3);
        // The one spent output is held aside; no stand-in source transaction
        // is built.
        let input = &tx.inputs()[0];
        assert!(input.source_transaction.is_none());
        let spent = input.source_output.as_ref().unwrap();
        assert_eq!(spent.satoshis.unwrap(), satoshis);
        assert_eq!(spent.locking_script.to_hex(), locking_script.to_hex());
        assert_eq!(input.source_satoshis(), Some(satoshis));
        assert_eq!(
            input.source_locking_script().unwrap().to_hex(),
            locking_script.to_hex()
        );
    }

    /// Since #843 `add_input_from` takes a `Txid`: the three texts its own
    /// checks refused are refused where the caller parses them.
    #[test]
    fn a_text_that_names_no_txid_is_refused_where_it_is_parsed_843() {
        for text in ["", "not_valid_hex!", "a477af6b2667c29670467e4e0728b685"] {
            assert_eq!(
                Txid::from_hex(text).unwrap_err().to_string(),
                "transaction error: txid must be a 32-byte hexadecimal transaction ID.",
                "{text:?}"
            );
        }
    }

    #[test]
    fn test_add_inputs_from_utxos() {
        use crate::transaction::input::Utxo;

        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();

        let utxos = vec![
            Utxo {
                txid: Txid::from_hex(
                    "a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458",
                )
                .unwrap(),
                vout: 0,
                satoshis: 100_000,
                locking_script: locking_script.clone(),
            },
            Utxo {
                txid: Txid::from_hex(
                    "b577af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58459",
                )
                .unwrap(),
                vout: 1,
                satoshis: 200_000,
                locking_script: locking_script.clone(),
            },
            Utxo {
                txid: Txid::from_hex(
                    "c677af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58460",
                )
                .unwrap(),
                vout: 2,
                satoshis: 300_000,
                locking_script: locking_script.clone(),
            },
        ];

        let mut tx = Transaction::new();
        tx.add_inputs_from_utxos(&utxos).unwrap();

        assert_eq!(tx.inputs().len(), 3);

        // Verify each input matches its UTXO
        for (i, utxo) in utxos.iter().enumerate() {
            assert_eq!(tx.inputs()[i].get_source_txid().unwrap(), utxo.txid);
            assert_eq!(tx.inputs()[i].source_output_index, utxo.vout);
            assert_eq!(tx.inputs()[i].source_satoshis().unwrap(), utxo.satoshis);
            assert_eq!(
                tx.inputs()[i].source_locking_script().unwrap().to_hex(),
                utxo.locking_script.to_hex()
            );
        }

        // Template should NOT be set (add_inputs_from_utxos does not set it)
        for input in tx.inputs() {
            assert!(input.unlocking_script_template.is_none());
        }
    }

    #[test]
    fn test_add_inputs_from_utxos_empty() {
        let utxos: Vec<crate::transaction::input::Utxo> = vec![];
        let mut tx = Transaction::new();
        tx.add_inputs_from_utxos(&utxos).unwrap();

        assert_eq!(tx.inputs().len(), 0);
    }

    #[test]
    fn test_add_input_from_tx_preserves_template() {
        use crate::script::{Script, SigningContext};

        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        let mut tx = Transaction::new();
        tx.add_input_from_tx(source_tx, 0, dummy_template())
            .unwrap();

        // The template should be set on the input
        assert!(tx.inputs()[0].unlocking_script_template.is_some());

        // Verify the template can produce an unlocking script
        let template = tx.inputs()[0].unlocking_script_template.as_ref().unwrap();
        let dummy_tx = Transaction::new();
        let raw_tx = dummy_tx.to_binary();
        let locking_script = Script::new();
        let ctx = SigningContext::new(&raw_tx, 0, 0, &locking_script);
        let result = template.sign(&ctx);
        assert!(result.is_ok());
    }
}

#[cfg(test)]
mod from_beef_subject_tests {
    use super::Transaction;
    use crate::transaction::Beef;

    /// A real two-tx BEEF (parent + child spending it, with a BUMP) — the same
    /// fixture the overlay engine's tests use. Parsed here and re-serialized in
    /// controlled wire orders.
    const CHAIN_BEEF_HEX: &str = "0100beef01fe636d0c0007021400fe507c0c7aa754cef1f7889d5fd395cf1f785dd7de98eed895dbedfe4e5bc70d1502ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e010b00bc4ff395efd11719b277694cface5aa50d085a0bb81f613f70313acd28cf4557010400574b2d9142b8d28b61d88e3b2c3f44d858411356b49a28a4643b6d1a6a092a5201030051a05fc84d531b5d250c23f4f886f6812f9fe3f402d61607f977b4ecd2701c19010000fd781529d58fc2523cf396a7f25440b409857e7e221766c57214b1d38c7b481f01010062f542f45ea3660f86c013ced80534cb5fd4c19d66c56e7e8c5d4bf2d40acc5e010100b121e91836fd7cd5102b654e9f72f3cf6fdbfd0b161c53a9c54b12c841126331020100000001cd4e4cac3c7b56920d1e7655e7e260d31f29d9a388d04910f1bbd72304a79029010000006b483045022100e75279a205a547c445719420aa3138bf14743e3f42618e5f86a19bde14bb95f7022064777d34776b05d816daf1699493fcdf2ef5a5ab1ad710d9c97bfb5b8f7cef3641210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013e660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000001000100000001ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e000000006a47304402203a61a2e931612b4bda08d541cfb980885173b8dcf64a3471238ae7abcd368d6402204cbf24f04b9aa2256d8901f0ed97866603d2be8324c2bfb7a37bf8fc90edd5b441210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013c660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000000";

    /// Re-serialize the fixture chain so the SUBJECT IS NOT LAST in wire order
    /// (the shape real wallet serializers emit — the zanaadu#284 trigger).
    /// `to_writer` on purpose: `to_binary` re-sorts parents-first and hides it.
    fn wire_order_beef(subject_first: bool) -> (Vec<u8>, String, String) {
        let parsed =
            Beef::from_binary(&crate::primitives::encoding::from_hex(CHAIN_BEEF_HEX).unwrap())
                .unwrap();
        let parent = parsed.txs()[0].tx().unwrap().clone();
        let child = parsed.txs()[1].tx().unwrap().clone();
        let (parent_id, child_id) = (parent.id(), child.id());
        assert_ne!(parent_id, child_id);

        let mut beef = Beef::new();
        if subject_first {
            beef.merge_transaction(child);
            beef.merge_transaction(parent);
        } else {
            beef.merge_transaction(parent);
            beef.merge_transaction(child);
        }

        let mut w = crate::primitives::encoding::Writer::new();
        beef.to_writer(&mut w).expect("the BEEF is writable");
        (w.into_bytes(), child_id, parent_id)
    }

    fn as_atomic(bytes: &[u8], subject: &str) -> Vec<u8> {
        let mut w = crate::primitives::encoding::Writer::new();
        w.write_u32_le(crate::transaction::beef_tx::ATOMIC_BEEF);
        let mut le = crate::primitives::encoding::from_hex(subject).unwrap();
        le.reverse();
        w.write_bytes(&le);
        w.write_bytes(bytes);
        w.into_bytes()
    }

    /// TS parity (`Transaction.fromAnyBeef`, ts-stack packages/sdk): the target
    /// is `txid ?? atomicTxid ?? last`. With the subject FIRST in wire order,
    /// txs.last() is the PARENT — the old behavior returned it.
    #[test]
    fn none_prefers_the_atomic_subject_over_wire_order() {
        let (bytes, child_id, parent_id) = wire_order_beef(true);
        let tx = Transaction::from_beef(&as_atomic(&bytes, &child_id), None).unwrap();
        assert_eq!(tx.id(), child_id, "atomic subject must win over txs.last()");
        assert_ne!(tx.id(), parent_id);
    }

    /// A plain (non-atomic) BEEF has no subject header; the last-tx fallback is
    /// the documented TS behavior and keeps working unchanged.
    #[test]
    fn none_falls_back_to_last_tx_for_plain_beef() {
        let (bytes, child_id, _parent_id) = wire_order_beef(false);
        let tx = Transaction::from_beef(&bytes, None).unwrap();
        assert_eq!(tx.id(), child_id);
    }

    /// An explicit txid outranks both the atomic header and wire order.
    #[test]
    fn explicit_txid_outranks_everything() {
        let (bytes, child_id, parent_id) = wire_order_beef(true);
        let tx = Transaction::from_beef(
            &as_atomic(&bytes, &child_id),
            Some(parent_id.parse().unwrap()),
        )
        .unwrap();
        assert_eq!(tx.id(), parent_id);
    }
}
