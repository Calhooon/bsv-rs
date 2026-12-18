//! Round trips of the wire's larger records through [`WireWriter`] and
//! [`WireReader`]: certificates, payments, basket insertions, internalize
//! outputs, actions with their inputs and outputs, wallet outputs, and several
//! types written one after another.
#![cfg(test)]

use super::*;
use crate::transaction::Txid;
use crate::wallet::types::{
    BasketInsertion, InternalizeOutput, WalletAction, WalletActionInput, WalletActionOutput,
    WalletCertificate, WalletOutput, WalletPayment,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;

    fn make_test_certificate() -> WalletCertificate {
        // Use valid 33-byte hex strings (compressed pubkey format)
        let pubkey = PrivateKey::random().public_key();
        let certifier = PrivateKey::random().public_key();
        let mut fields = SeededIndexMap::<String, String>::default();
        fields.insert("name".to_string(), "encrypted_value_1".to_string());
        fields.insert("email".to_string(), "encrypted_value_2".to_string());

        // Type and serial must be valid base64-encoded 32-byte values (Go format)
        let type_bytes = [0xaa; 32];
        let serial_bytes = [0xbb; 32];

        WalletCertificate {
            certificate_type: crate::primitives::to_base64(&type_bytes),
            subject: pubkey.to_hex(),
            serial_number: crate::primitives::to_base64(&serial_bytes),
            certifier: certifier.to_hex(),
            revocation_outpoint: format!("{}.0", crate::primitives::to_hex(&[0xcc; 32])),
            signature: "3006020101020101".to_string(),
            fields,
        }
    }

    #[test]
    fn test_wallet_certificate_roundtrip() {
        let cert = make_test_certificate();

        let mut writer = WireWriter::new();
        writer.write_wallet_certificate(&cert).unwrap();
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_certificate().unwrap();

        assert_eq!(read.certificate_type, cert.certificate_type);
        assert_eq!(read.serial_number, cert.serial_number);
        assert_eq!(read.revocation_outpoint, cert.revocation_outpoint);
        assert_eq!(read.signature, cert.signature);
        assert_eq!(read.fields, cert.fields);
    }

    #[test]
    fn test_optional_wallet_certificate_roundtrip() {
        // Some certificate
        let cert = make_test_certificate();
        let mut writer = WireWriter::new();
        writer
            .write_optional_wallet_certificate(Some(&cert))
            .unwrap();
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_optional_wallet_certificate().unwrap();
        assert!(read.is_some());
        let read = read.unwrap();
        assert_eq!(read.certificate_type, cert.certificate_type);

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_wallet_certificate(None).unwrap();
        let mut reader = WireReader::new(writer.as_bytes());
        assert!(reader.read_optional_wallet_certificate().unwrap().is_none());
    }

    #[test]
    fn test_wallet_payment_roundtrip() {
        let payment = WalletPayment {
            derivation_prefix: "prefix_abc123".to_string(),
            derivation_suffix: "suffix_xyz789".to_string(),
            sender_identity_key: PrivateKey::random().public_key().to_hex(),
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_payment(&payment);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_payment().unwrap();
        assert_eq!(read.derivation_prefix, payment.derivation_prefix);
        assert_eq!(read.derivation_suffix, payment.derivation_suffix);
        assert_eq!(read.sender_identity_key, payment.sender_identity_key);
    }

    #[test]
    fn test_optional_wallet_payment_roundtrip() {
        // Some
        let payment = WalletPayment {
            derivation_prefix: "pfx".to_string(),
            derivation_suffix: "sfx".to_string(),
            sender_identity_key: "deadbeef".to_string(),
        };
        let mut writer = WireWriter::new();
        writer.write_optional_wallet_payment(Some(&payment));
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_optional_wallet_payment().unwrap().unwrap();
        assert_eq!(read.derivation_prefix, payment.derivation_prefix);

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_wallet_payment(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert!(reader.read_optional_wallet_payment().unwrap().is_none());
    }

    #[test]
    fn test_basket_insertion_roundtrip() {
        // Full basket insertion
        let insertion = BasketInsertion {
            basket: "my-basket".to_string(),
            custom_instructions: Some("special instructions".to_string()),
            tags: Some(vec!["tag1".to_string(), "tag2".to_string()]),
        };

        let mut writer = WireWriter::new();
        writer.write_basket_insertion(&insertion);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_basket_insertion().unwrap();
        assert_eq!(read.basket, insertion.basket);
        assert_eq!(read.custom_instructions, insertion.custom_instructions);
        assert_eq!(read.tags, insertion.tags);

        // Minimal basket insertion
        let minimal = BasketInsertion {
            basket: "simple".to_string(),
            custom_instructions: None,
            tags: None,
        };

        let mut writer = WireWriter::new();
        writer.write_basket_insertion(&minimal);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_basket_insertion().unwrap();
        assert_eq!(read.basket, minimal.basket);
        assert_eq!(read.custom_instructions, None);
        assert_eq!(read.tags, None);
    }

    #[test]
    fn test_optional_basket_insertion_roundtrip() {
        let insertion = BasketInsertion {
            basket: "test-basket".to_string(),
            custom_instructions: None,
            tags: None,
        };

        // Some
        let mut writer = WireWriter::new();
        writer.write_optional_basket_insertion(Some(&insertion));
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_optional_basket_insertion().unwrap().unwrap();
        assert_eq!(read.basket, "test-basket");

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_basket_insertion(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert!(reader.read_optional_basket_insertion().unwrap().is_none());
    }

    #[test]
    fn test_internalize_output_roundtrip() {
        // With payment
        let output = InternalizeOutput {
            output_index: 0,
            protocol: "wallet payment".to_string(),
            payment_remittance: Some(WalletPayment {
                derivation_prefix: "prefix".to_string(),
                derivation_suffix: "suffix".to_string(),
                sender_identity_key: "sender_key_hex".to_string(),
            }),
            insertion_remittance: None,
        };

        let mut writer = WireWriter::new();
        writer.write_internalize_output(&output);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_internalize_output().unwrap();
        assert_eq!(read.output_index, 0);
        assert_eq!(read.protocol, "wallet payment");
        assert!(read.payment_remittance.is_some());
        assert!(read.insertion_remittance.is_none());

        // With basket insertion
        let output2 = InternalizeOutput {
            output_index: 5,
            protocol: "basket insertion".to_string(),
            payment_remittance: None,
            insertion_remittance: Some(BasketInsertion {
                basket: "tokens".to_string(),
                custom_instructions: Some("mint".to_string()),
                tags: Some(vec!["nft".to_string()]),
            }),
        };

        let mut writer = WireWriter::new();
        writer.write_internalize_output(&output2);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_internalize_output().unwrap();
        assert_eq!(read.output_index, 5);
        assert!(read.payment_remittance.is_none());
        assert!(read.insertion_remittance.is_some());
        assert_eq!(read.insertion_remittance.unwrap().basket, "tokens");
    }

    #[test]
    fn test_wallet_action_input_roundtrip() {
        // Full input
        let input = WalletActionInput {
            source_outpoint: Outpoint::new(Txid::from_display_bytes([0xab; 32]), 0),
            source_satoshis: 50_000,
            source_locking_script: Some(vec![0x76, 0xa9, 0x14]),
            unlocking_script: Some(vec![0x48, 0x30, 0x45]),
            input_description: "spending utxo".to_string(),
            sequence_number: 0xffff_fffe,
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action_input(&input);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action_input().unwrap();
        assert_eq!(read.source_outpoint.txid, input.source_outpoint.txid);
        assert_eq!(read.source_outpoint.vout, input.source_outpoint.vout);
        assert_eq!(read.source_satoshis, input.source_satoshis);
        assert_eq!(read.source_locking_script, input.source_locking_script);
        assert_eq!(read.unlocking_script, input.unlocking_script);
        assert_eq!(read.input_description, input.input_description);
        assert_eq!(read.sequence_number, input.sequence_number);

        // Minimal input (no optional scripts)
        let minimal = WalletActionInput {
            source_outpoint: Outpoint::new(Txid::from_display_bytes([0x00; 32]), 42),
            source_satoshis: 0,
            source_locking_script: None,
            unlocking_script: None,
            input_description: String::new(),
            sequence_number: 0xffff_ffff,
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action_input(&minimal);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action_input().unwrap();
        assert_eq!(read.source_locking_script, None);
        assert_eq!(read.unlocking_script, None);
        assert_eq!(read.source_satoshis, 0);
    }

    #[test]
    fn test_wallet_action_output_roundtrip() {
        // Full output
        let output = WalletActionOutput {
            satoshis: 100_000,
            locking_script: Some(vec![0x76, 0xa9, 0x14, 0x00, 0x88, 0xac]),
            spendable: true,
            custom_instructions: Some("custom data here".to_string()),
            tags: vec!["payment".to_string(), "invoice".to_string()],
            output_index: 0,
            output_description: "payment to recipient".to_string(),
            basket: "payments".to_string(),
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action_output(&output);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action_output().unwrap();
        assert_eq!(read.satoshis, output.satoshis);
        assert_eq!(read.locking_script, output.locking_script);
        assert_eq!(read.spendable, output.spendable);
        assert_eq!(read.custom_instructions, output.custom_instructions);
        assert_eq!(read.tags, output.tags);
        assert_eq!(read.output_index, output.output_index);
        assert_eq!(read.output_description, output.output_description);
        assert_eq!(read.basket, output.basket);

        // Minimal output
        let minimal = WalletActionOutput {
            satoshis: 0,
            locking_script: None,
            spendable: false,
            custom_instructions: None,
            tags: vec![],
            output_index: 1,
            output_description: String::new(),
            basket: String::new(),
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action_output(&minimal);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action_output().unwrap();
        assert_eq!(read.satoshis, 0);
        assert_eq!(read.locking_script, None);
        assert!(!read.spendable);
        assert_eq!(read.custom_instructions, None);
        assert_eq!(read.tags, <[String; 0]>::default());
    }

    #[test]
    fn test_wallet_action_roundtrip() {
        // Full action with inputs and outputs
        let action = WalletAction {
            txid: Txid::from_display_bytes([0xab; 32]),
            satoshis: 50_000,
            status: ActionStatus::Completed,
            is_outgoing: true,
            description: "sent payment".to_string(),
            labels: Some(vec!["outgoing".to_string(), "payment".to_string()]),
            version: 1,
            lock_time: 0,
            inputs: Some(vec![WalletActionInput {
                source_outpoint: Outpoint::new(Txid::from_display_bytes([0xcc; 32]), 0),
                source_satoshis: 100_000,
                source_locking_script: Some(vec![0x76, 0xa9]),
                unlocking_script: Some(vec![0x48, 0x30]),
                input_description: "funding utxo".to_string(),
                sequence_number: 0xffff_ffff,
            }]),
            outputs: Some(vec![WalletActionOutput {
                satoshis: 50_000,
                locking_script: Some(vec![0x76, 0xa9, 0x14]),
                spendable: false,
                custom_instructions: None,
                tags: vec!["payment".to_string()],
                output_index: 0,
                output_description: "recipient output".to_string(),
                basket: String::new(),
            }]),
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action(&action);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action().unwrap();
        assert_eq!(read.txid, action.txid);
        assert_eq!(read.satoshis, action.satoshis);
        assert_eq!(read.status, action.status);
        assert_eq!(read.is_outgoing, action.is_outgoing);
        assert_eq!(read.description, action.description);
        assert_eq!(read.labels, action.labels);
        assert_eq!(read.version, action.version);
        assert_eq!(read.lock_time, action.lock_time);
        assert!(read.inputs.is_some());
        assert_eq!(read.inputs.as_ref().unwrap().len(), 1);
        assert!(read.outputs.is_some());
        assert_eq!(read.outputs.as_ref().unwrap().len(), 1);

        // Negative satoshis (outgoing tx)
        let outgoing = WalletAction {
            txid: Txid::from_display_bytes([0x11; 32]),
            satoshis: -25_000,
            status: ActionStatus::Sending,
            is_outgoing: true,
            description: "outgoing".to_string(),
            labels: None,
            version: 1,
            lock_time: 500_000,
            inputs: None,
            outputs: None,
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_action(&outgoing);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_action().unwrap();
        assert_eq!(read.satoshis, -25_000);
        assert_eq!(read.status, ActionStatus::Sending);
        assert!(read.inputs.is_none());
        assert!(read.outputs.is_none());
        assert_eq!(read.labels, None);
    }

    #[test]
    fn test_wallet_output_roundtrip() {
        // Full output
        let output = WalletOutput {
            satoshis: 75_000,
            locking_script: Some(vec![0x76, 0xa9, 0x14, 0x00, 0x88, 0xac]),
            spendable: true,
            custom_instructions: Some("custom".to_string()),
            tags: Some(vec!["utxo".to_string()]),
            outpoint: Outpoint::new(Txid::from_display_bytes([0xdd; 32]), 1),
            labels: Some(vec!["label1".to_string(), "label2".to_string()]),
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_output(&output);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_output().unwrap();
        assert_eq!(read.satoshis, output.satoshis);
        assert_eq!(read.locking_script, output.locking_script);
        assert_eq!(read.spendable, output.spendable);
        assert_eq!(read.custom_instructions, output.custom_instructions);
        assert_eq!(read.tags, output.tags);
        assert_eq!(read.outpoint.txid, output.outpoint.txid);
        assert_eq!(read.outpoint.vout, output.outpoint.vout);
        assert_eq!(read.labels, output.labels);

        // Minimal output (spendable not on wire, defaults to true on read)
        let minimal = WalletOutput {
            satoshis: 546,
            locking_script: None,
            spendable: false,
            custom_instructions: None,
            tags: None,
            outpoint: Outpoint::new(Txid::from_display_bytes([0x00; 32]), 0),
            labels: None,
        };

        let mut writer = WireWriter::new();
        writer.write_wallet_output(&minimal);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_wallet_output().unwrap();
        assert_eq!(read.satoshis, 546);
        assert_eq!(read.locking_script, None);
        // Go wire format has no spendable field; defaults to true on read
        assert!(read.spendable);
        assert_eq!(read.custom_instructions, None);
        assert_eq!(read.tags, None);
        assert_eq!(read.labels, None);
    }

    #[test]
    fn test_txid_hex_roundtrip() {
        let txid = crate::primitives::to_hex(&[0xab; 32]);
        let mut writer = WireWriter::new();
        writer.write_txid_hex(&txid).unwrap();
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_txid_hex().unwrap();
        assert_eq!(read, txid);
    }

    #[test]
    fn test_outpoint_string_roundtrip() {
        let outpoint_str = format!("{}.42", crate::primitives::to_hex(&[0xee; 32]));
        let mut writer = WireWriter::new();
        writer.write_outpoint_string(&outpoint_str).unwrap();
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_outpoint_string().unwrap();
        assert_eq!(read, outpoint_str);
    }

    #[test]
    fn test_multiple_types_sequential() {
        // Write multiple different types into a single buffer, then read them all back
        let mut writer = WireWriter::new();

        writer.write_u8(42);
        writer.write_signed_var_int("v", 100).unwrap();
        writer.write_string("hello");
        writer.write_optional_string(None);
        writer.write_optional_bool(Some(true));
        writer.write_outpoint(&Outpoint::new(Txid::from_display_bytes([0xff; 32]), 7));
        writer.write_counterparty(Some(&Counterparty::Self_));
        writer.write_protocol_id(&Protocol::new(SecurityLevel::App, "test protocol"));
        writer.write_action_status(Some(ActionStatus::Completed));

        let mut reader = WireReader::new(writer.as_bytes());

        assert_eq!(reader.read_u8().unwrap(), 42);
        assert_eq!(reader.read_signed_var_int().unwrap(), 100);
        assert_eq!(reader.read_string().unwrap(), "hello");
        assert_eq!(reader.read_optional_string().unwrap(), None);
        assert_eq!(reader.read_optional_bool().unwrap(), Some(true));
        let op = reader.read_outpoint().unwrap();
        assert_eq!(op.txid, Txid::from_display_bytes([0xff; 32]));
        assert_eq!(op.vout, 7);
        assert_eq!(
            reader.read_counterparty().unwrap(),
            Some(Counterparty::Self_)
        );
        let proto = reader.read_protocol_id().unwrap();
        assert_eq!(proto.security_level, SecurityLevel::App);
        assert_eq!(proto.protocol_name, "test protocol");
        assert_eq!(
            reader.read_action_status().unwrap(),
            Some(ActionStatus::Completed)
        );

        assert!(reader.is_empty());
    }

    #[test]
    fn test_empty_collections() {
        // Empty string
        let mut writer = WireWriter::new();
        writer.write_string("");
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string().unwrap(), "");

        // Empty string array
        let mut writer = WireWriter::new();
        writer.write_string_array(&[]);
        let mut reader = WireReader::new(writer.as_bytes());
        let arr = reader.read_string_array().unwrap();
        assert_eq!(arr, <[String; 0]>::default());

        // Empty string map
        let empty_map: SeededIndexMap<String, String> = SeededIndexMap::default();
        let mut writer = WireWriter::new();
        writer.write_string_map(&empty_map);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_map().unwrap(), empty_map);
    }

    #[test]
    fn test_unicode_strings_roundtrip() {
        let unicode_strings = ["日本語テスト", "Ü̈ñîcödé", "🚀💰🔐", "mixed ASCII and 中文"];

        for s in unicode_strings {
            let mut writer = WireWriter::new();
            writer.write_string(s);
            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_string().unwrap(), s);
        }
    }

    #[test]
    fn test_large_data_roundtrip() {
        // Large string (1000 chars)
        let large_string: String = "x".repeat(1000);
        let mut writer = WireWriter::new();
        writer.write_string(&large_string);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string().unwrap(), large_string);

        // Large byte array
        let large_bytes: Vec<u8> = (0..=255).cycle().take(4096).collect();
        let mut writer = WireWriter::new();
        writer.write_optional_bytes(Some(&large_bytes));
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_bytes().unwrap().unwrap(), large_bytes);
    }

    #[test]
    fn test_protocol_id_all_security_levels() {
        for level in [
            SecurityLevel::Silent,
            SecurityLevel::App,
            SecurityLevel::Counterparty,
        ] {
            let protocol = Protocol::new(level, "test protocol for level");
            let mut writer = WireWriter::new();
            writer.write_protocol_id(&protocol);
            let mut reader = WireReader::new(writer.as_bytes());
            let read = reader.read_protocol_id().unwrap();
            assert_eq!(read.security_level, level);
            assert_eq!(read.protocol_name, "test protocol for level");
        }
    }

    #[test]
    fn test_wallet_action_all_statuses() {
        let statuses = [
            ActionStatus::Completed,
            ActionStatus::Unprocessed,
            ActionStatus::Sending,
            ActionStatus::Unproven,
            ActionStatus::Unsigned,
            ActionStatus::NoSend,
            ActionStatus::NonFinal,
            ActionStatus::Failed,
        ];

        for status in statuses {
            let action = WalletAction {
                txid: Txid::from_display_bytes([0x00; 32]),
                satoshis: 0,
                status,
                is_outgoing: false,
                description: "test".to_string(),
                labels: None,
                version: 1,
                lock_time: 0,
                inputs: None,
                outputs: None,
            };

            let mut writer = WireWriter::new();
            writer.write_wallet_action(&action);
            let mut reader = WireReader::new(writer.as_bytes());
            let read = reader.read_wallet_action().unwrap();
            assert_eq!(read.status, status);
        }
    }
}
