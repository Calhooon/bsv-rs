//! Round trips of the wire's scalars and small records through [`WireWriter`]
//! and [`WireReader`]: varints, strings, optional values, outpoints,
//! counterparties, protocol IDs, action statuses, string maps, send-with
//! results and signAction spends.
#![cfg(test)]

use super::*;
use crate::transaction::Txid;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;

    /// #705: `with_capacity` reserves the room it is asked for before any
    /// byte is written (`Writer::with_capacity`, `Vec::with_capacity`), where
    /// `new` reserves none: the buffer of a writer built for 48 bytes holds
    /// room for 48 without growing.
    #[test]
    fn a_writer_built_for_n_bytes_holds_room_for_them_before_a_write_705() {
        let reserved = WireWriter::with_capacity(48).inner.into_bytes();
        assert_eq!(reserved, <[u8; 0]>::default());
        assert!(reserved.capacity() >= 48, "{}", reserved.capacity());
        assert_eq!(WireWriter::new().inner.into_bytes().capacity(), 0);
    }

    #[test]
    fn test_signed_var_int_roundtrip() {
        for val in [0, 1, -1, 127, 128, 252, 253, 1000, i64::MAX] {
            let mut writer = WireWriter::new();
            writer.write_signed_var_int("v", val).unwrap();
            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_signed_var_int().unwrap(), val);
        }
        for val in [-2, i64::MIN] {
            assert!(WireWriter::new().write_signed_var_int("v", val).is_err());
        }
    }

    #[test]
    fn test_optional_var_int() {
        // Test Some value
        let mut writer = WireWriter::new();
        writer.write_optional_var_int(Some(42));

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_var_int().unwrap(), Some(42));

        // Test None
        let mut writer = WireWriter::new();
        writer.write_optional_var_int(None);

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_var_int().unwrap(), None);
    }

    #[test]
    fn test_string_roundtrip() {
        let mut writer = WireWriter::new();
        writer.write_string("Hello, BSV!");

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string().unwrap(), "Hello, BSV!");
    }

    #[test]
    fn test_optional_string() {
        // Test Some
        let mut writer = WireWriter::new();
        writer.write_optional_string(Some("test"));

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(
            reader.read_optional_string().unwrap(),
            Some("test".to_string())
        );

        // Test None
        let mut writer = WireWriter::new();
        writer.write_optional_string(None);

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_string().unwrap(), None);
    }

    #[test]
    fn test_optional_bool() {
        for val in [None, Some(false), Some(true)] {
            let mut writer = WireWriter::new();
            writer.write_optional_bool(val);

            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_optional_bool().unwrap(), val);
        }
    }

    #[test]
    fn test_outpoint_roundtrip() {
        let txid = Txid::from_display_bytes([0xab; 32]);
        let outpoint = Outpoint::new(txid, 42);

        let mut writer = WireWriter::new();
        writer.write_outpoint(&outpoint);

        let mut reader = WireReader::new(writer.as_bytes());
        let read_outpoint = reader.read_outpoint().unwrap();

        assert_eq!(read_outpoint.txid, outpoint.txid);
        assert_eq!(read_outpoint.vout, outpoint.vout);
    }

    #[test]
    fn test_counterparty_roundtrip() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();

        let test_cases: Vec<Option<Counterparty>> = vec![
            None,
            Some(Counterparty::Self_),
            Some(Counterparty::Anyone),
            Some(Counterparty::Other(public_key)),
        ];

        for cp in test_cases {
            let mut writer = WireWriter::new();
            writer.write_counterparty(cp.as_ref());

            let mut reader = WireReader::new(writer.as_bytes());
            let read_cp = reader.read_counterparty().unwrap();

            match (&cp, &read_cp) {
                (None, None) => {}
                (Some(Counterparty::Self_), Some(Counterparty::Self_)) => {}
                (Some(Counterparty::Anyone), Some(Counterparty::Anyone)) => {}
                (Some(Counterparty::Other(a)), Some(Counterparty::Other(b))) => {
                    assert_eq!(a.to_compressed(), b.to_compressed());
                }
                _ => panic!("counterparty mismatch: {cp:?} vs {read_cp:?}"),
            }
        }
    }

    #[test]
    fn test_protocol_id_roundtrip() {
        let protocol = Protocol::new(SecurityLevel::App, "test protocol");

        let mut writer = WireWriter::new();
        writer.write_protocol_id(&protocol);

        let mut reader = WireReader::new(writer.as_bytes());
        let read_protocol = reader.read_protocol_id().unwrap();

        assert_eq!(read_protocol.security_level, protocol.security_level);
        assert_eq!(read_protocol.protocol_name, protocol.protocol_name);
    }

    #[test]
    fn test_action_status_roundtrip() {
        let statuses = [
            None,
            Some(ActionStatus::Completed),
            Some(ActionStatus::Unprocessed),
            Some(ActionStatus::Sending),
            Some(ActionStatus::Unproven),
            Some(ActionStatus::Unsigned),
            Some(ActionStatus::NoSend),
            Some(ActionStatus::NonFinal),
            Some(ActionStatus::Failed),
        ];

        for status in statuses {
            let mut writer = WireWriter::new();
            writer.write_action_status(status);

            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_action_status().unwrap(), status);
        }
    }

    #[test]
    fn test_string_array_roundtrip() {
        let strings = vec!["foo".to_string(), "bar".to_string(), "baz".to_string()];

        let mut writer = WireWriter::new();
        writer.write_string_array(&strings);

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_array().unwrap(), strings);
    }

    #[test]
    fn string_array_with_an_empty_entry_roundtrips() {
        let strings = vec![String::new(), "a".to_string()];
        let mut writer = WireWriter::new();
        writer.write_string_array(&strings);

        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_array(), Ok(strings));
        assert!(reader.is_empty());
        assert_eq!(writer.as_bytes(), b"\x02\x00\x01a");
    }

    // =========================================================================
    // Wire Protocol Complex Type Roundtrip Tests
    // =========================================================================

    #[test]
    fn test_optional_bytes_roundtrip() {
        // Some bytes
        let mut writer = WireWriter::new();
        writer.write_optional_bytes(Some(&[1, 2, 3, 4, 5]));
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(
            reader.read_optional_bytes().unwrap(),
            Some(vec![1, 2, 3, 4, 5])
        );

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_bytes(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_bytes().unwrap(), None);

        // Empty bytes - Go treats empty same as nil (both write NIL_SENTINEL)
        let mut writer = WireWriter::new();
        writer.write_optional_bytes(Some(&[]));
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_bytes().unwrap(), None);
    }

    #[test]
    fn test_optional_string_array_roundtrip() {
        // Some array
        let strings = vec!["alpha".to_string(), "beta".to_string()];
        let mut writer = WireWriter::new();
        writer.write_optional_string_array(Some(&strings));
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_array().unwrap(), strings);

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_string_array(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_array().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn test_optional_protocol_id_roundtrip() {
        // Some protocol
        let protocol = Protocol::new(SecurityLevel::Counterparty, "linkage protocol");
        let mut writer = WireWriter::new();
        writer.write_optional_protocol_id(Some(&protocol));
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_optional_protocol_id().unwrap();
        assert!(read.is_some());
        let read = read.unwrap();
        assert_eq!(read.security_level, SecurityLevel::Counterparty);
        assert_eq!(read.protocol_name, "linkage protocol");

        // None
        let mut writer = WireWriter::new();
        writer.write_optional_protocol_id(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_protocol_id().unwrap(), None);
    }

    #[test]
    fn test_optional_query_mode_roundtrip() {
        for mode in [None, Some(QueryMode::Any), Some(QueryMode::All)] {
            let mut writer = WireWriter::new();
            writer.write_optional_query_mode(mode);
            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_optional_query_mode().unwrap(), mode);
        }
    }

    #[test]
    fn test_string_map_roundtrip() {
        let mut map = SeededIndexMap::<String, String>::default();
        map.insert("key1".to_string(), "value1".to_string());
        map.insert("key2".to_string(), "value2".to_string());
        map.insert("key3".to_string(), "value3".to_string());

        let mut writer = WireWriter::new();
        writer.write_string_map(&map);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_map().unwrap(), map);

        // Empty map
        let empty_map = SeededIndexMap::<String, String>::default();
        let mut writer = WireWriter::new();
        writer.write_string_map(&empty_map);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_string_map().unwrap(), empty_map);
    }

    #[test]
    fn test_optional_string_map_roundtrip() {
        // Some map: a count and its pairs
        let mut map = SeededIndexMap::<String, String>::default();
        map.insert("a".to_string(), "b".to_string());

        let mut writer = WireWriter::new();
        writer.write_string_map(&map);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_string_map().unwrap(), Some(map));

        // None: the NIL sentinel
        let mut writer = WireWriter::new();
        writer.write_var_int(NIL_SENTINEL);
        let mut reader = WireReader::new(writer.as_bytes());
        assert_eq!(reader.read_optional_string_map().unwrap(), None);
    }

    #[test]
    fn test_send_with_result_status_roundtrip() {
        // The byte is the reference's (#590), not only a roundtrip.
        for (status, byte) in [
            (SendWithResultStatus::Unproven, 1),
            (SendWithResultStatus::Sending, 2),
            (SendWithResultStatus::Failed, 3),
        ] {
            let mut writer = WireWriter::new();
            writer.write_send_with_result_status(status);
            assert_eq!(writer.as_bytes(), [byte]);
            let mut reader = WireReader::new(writer.as_bytes());
            assert_eq!(reader.read_send_with_result_status().unwrap(), status);
        }
    }

    #[test]
    fn test_send_with_result_roundtrip() {
        let result = SendWithResult {
            txid: Txid::from_display_bytes([0xaa; 32]),
            status: SendWithResultStatus::Sending,
        };

        let mut writer = WireWriter::new();
        writer.write_send_with_result(&result);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_send_with_result().unwrap();

        assert_eq!(read.txid, result.txid);
        assert_eq!(read.status, result.status);
    }

    #[test]
    fn test_send_with_result_array_roundtrip() {
        // Some array
        let results = vec![
            SendWithResult {
                txid: Txid::from_display_bytes([0x11; 32]),
                status: SendWithResultStatus::Unproven,
            },
            SendWithResult {
                txid: Txid::from_display_bytes([0x22; 32]),
                status: SendWithResultStatus::Failed,
            },
        ];

        let mut writer = WireWriter::new();
        writer.write_send_with_result_array(Some(&results));
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_send_with_result_array().unwrap().unwrap();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].txid, results[0].txid);
        assert_eq!(read[0].status, results[0].status);
        assert_eq!(read[1].txid, results[1].txid);
        assert_eq!(read[1].status, results[1].status);

        // None
        let mut writer = WireWriter::new();
        writer.write_send_with_result_array(None);
        let mut reader = WireReader::new(writer.as_bytes());
        assert!(reader.read_send_with_result_array().unwrap().is_none());

        // Empty array
        let mut writer = WireWriter::new();
        writer.write_send_with_result_array(Some(&[]));
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_send_with_result_array().unwrap().unwrap();
        assert_eq!(read, <[SendWithResult; 0]>::default());
    }

    #[test]
    fn test_sign_action_spend_roundtrip() {
        // With sequence number
        let spend = SignActionSpend {
            unlocking_script: vec![0x48, 0x30, 0x45, 0x02, 0x21],
            sequence_number: Some(0xffff_fffe),
        };

        let mut writer = WireWriter::new();
        writer.write_sign_action_spend(&spend);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_sign_action_spend().unwrap();
        assert_eq!(read.unlocking_script, spend.unlocking_script);
        assert_eq!(read.sequence_number, spend.sequence_number);

        // Without sequence number
        let spend_no_seq = SignActionSpend {
            unlocking_script: vec![0x00],
            sequence_number: None,
        };

        let mut writer = WireWriter::new();
        writer.write_sign_action_spend(&spend_no_seq);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_sign_action_spend().unwrap();
        assert_eq!(read.unlocking_script, spend_no_seq.unlocking_script);
        assert_eq!(read.sequence_number, None);
    }

    #[test]
    fn test_sign_action_spends_map_roundtrip() {
        let mut spends = HashMap::new();
        spends.insert(
            0,
            SignActionSpend {
                unlocking_script: vec![0x01, 0x02, 0x03],
                sequence_number: Some(0xffff_ffff),
            },
        );
        spends.insert(
            3,
            SignActionSpend {
                unlocking_script: vec![0xaa, 0xbb],
                sequence_number: None,
            },
        );

        let mut writer = WireWriter::new();
        writer.write_sign_action_spends(&spends);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_sign_action_spends().unwrap();
        assert_eq!(read.len(), spends.len());
        for (key, val) in &spends {
            let read_val = read.get(key).unwrap();
            assert_eq!(read_val.unlocking_script, val.unlocking_script);
            assert_eq!(read_val.sequence_number, val.sequence_number);
        }

        // Empty map
        let empty: HashMap<u32, SignActionSpend> = HashMap::new();
        let mut writer = WireWriter::new();
        writer.write_sign_action_spends(&empty);
        let mut reader = WireReader::new(writer.as_bytes());
        let read = reader.read_sign_action_spends().unwrap();
        assert!(read.is_empty());
    }

    /// Every answer and refusal of the string, string map and protocol ID
    /// readers, and where each leaves the cursor, over the writer's bytes for
    /// each value, every prefix of them, and the bytes a peer may send instead
    /// (a name that is not UTF-8, a level other than 0, 1, 2 or 255, a count
    /// past the bytes left), one line a reading.
    fn string_and_protocol_readers_transcript() -> String {
        let mut map = SeededIndexMap::<String, String>::default();
        map.insert("k\u{e9}".to_string(), "v".to_string());
        map.insert("a".to_string(), String::new());
        map.insert("k\u{e9}".to_string(), "later".to_string());
        let protocol = Protocol::new(SecurityLevel::Counterparty, "wire tests");
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        for value in [Some("ab\u{e9}"), Some(""), None] {
            let mut writer = WireWriter::new();
            writer.write_optional_string(value);
            inputs.push(writer.as_bytes().to_vec());
        }
        let mut writer = WireWriter::new();
        writer.write_string_map(&map);
        inputs.push(writer.as_bytes().to_vec());
        for value in [Some(&protocol), None] {
            let mut writer = WireWriter::new();
            writer.write_optional_protocol_id(value);
            inputs.push(writer.as_bytes().to_vec());
        }
        let mut writer = WireWriter::new();
        writer.write_protocol_id(&protocol);
        inputs.push(writer.as_bytes().to_vec());
        inputs.push(vec![0x02, 0xff, 0xfe]);
        inputs.push(vec![0x01, 0x01, 0x80]);
        inputs.push(vec![0x07, 0x00]);
        inputs.push(vec![0xff, 0x02, 0xff, 0xfe]);
        inputs.push(vec![0xfd, 0xff, 0xff, 0x00]);
        let mut writer = WireWriter::new();
        writer.write_var_int(NIL_SENTINEL);
        inputs.push(writer.as_bytes().to_vec());
        let mut lines = String::new();
        for input in &inputs {
            for end in 0..=input.len() {
                let bytes = &input[..end];
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_string());
                lines.push_str(&format!(
                    "{bytes:02x?} string {answer} rest {}\n",
                    reader.remaining()
                ));
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_optional_string());
                lines.push_str(&format!(
                    "{bytes:02x?} optional string {answer} rest {}\n",
                    reader.remaining()
                ));
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_string_map());
                lines.push_str(&format!(
                    "{bytes:02x?} map {answer} rest {}\n",
                    reader.remaining()
                ));
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_optional_string_map());
                lines.push_str(&format!(
                    "{bytes:02x?} optional map {answer} rest {}\n",
                    reader.remaining()
                ));
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_protocol_id());
                lines.push_str(&format!(
                    "{bytes:02x?} protocol {answer} rest {}\n",
                    reader.remaining()
                ));
                let mut reader = WireReader::new(bytes);
                let answer = format!("{:?}", reader.read_optional_protocol_id());
                lines.push_str(&format!(
                    "{bytes:02x?} optional protocol {answer} rest {}\n",
                    reader.remaining()
                ));
            }
        }
        lines
    }

    /// #1328: the string, string map and protocol ID readers, each written
    /// once, give the answer, the refusal in its words and the cursor that
    /// the readers before the change gave, for every input of the transcript
    /// (its digest pinned on the code before the change).
    #[test]
    fn the_string_map_and_protocol_readers_answer_as_before_1328() {
        let transcript = string_and_protocol_readers_transcript();
        let digest = to_hex(&crate::primitives::sha256(transcript.as_bytes()));
        assert_eq!(
            digest, "fe47b9ec4a7a73e3b984ebe0570fb423f5f1c683a234dc70ad40cdb7201160f1",
            "{transcript}"
        );
        for (bytes, words) in [
            (&[0x02, 0xff, 0xfe][..], "invalid UTF-8"),
            (
                &[0x07, 0x00][..],
                "Invalid security level: expected 0, 1, or 2, received 7",
            ),
        ] {
            assert!(transcript.lines().any(|line| line.starts_with(&format!("{bytes:02x?} ")) && line.contains(words)), "{words}");
        }
    }
}
