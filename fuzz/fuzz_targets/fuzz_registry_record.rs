#![no_main]
//! A held registry record re-derived from its own BEEF before a revoke or an
//! update spends it (#1075): `RegistryClient::revoke_own_registry_entry` and
//! `update_definition` on a record whose txid, output index, locking script
//! and BEEF are arbitrary, over a `ProtoWallet` of the scalar 9 (the operator
//! of the recorded tokens the seeds carry).
//!
//! The input: byte 0 the shape (bit 0: an update, else a revoke; bits 1 and
//! 2: the definition type, their value modulo 3; bit 3: the txid is bytes 1
//! to 32 in hex, else the id of the BEEF's last entry when the BEEF parses;
//! bit 4: the txid and the locking script written in upper case; bit 5: the
//! locking script is the input's, else the script of the output at the index
//! of the BEEF's transaction of that txid), bytes 1 to 32 the txid, bytes 33
//! to 36 the output index (little-endian), bytes 37 and 38 the locking
//! script's length (little-endian), then the locking script, and the rest the
//! BEEF.
//!
//! The assertion: each door returns, never panics.
use bsv_rs::primitives::{to_hex, PrivateKey};
use bsv_rs::registry::{
    BasketDefinitionData, CertificateDefinitionData, DefinitionData, DefinitionType,
    ProtocolDefinitionData, RegistryClient, RegistryClientConfig, RegistryRecord, TokenData,
};
use bsv_rs::transaction::Beef;
use bsv_rs::wallet::{ProtoWallet, Protocol, SecurityLevel};
use libfuzzer_sys::fuzz_target;

fn wallet() -> ProtoWallet {
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    ProtoWallet::new(Some(PrivateKey::from_bytes(&scalar).unwrap()))
}

fuzz_target!(|data: &[u8]| {
    let Some((&shape, rest)) = data.split_first() else {
        return;
    };
    if rest.len() < 38 {
        return;
    }
    let (txid_bytes, rest) = rest.split_at(32);
    let (index_bytes, rest) = rest.split_at(4);
    let (length_bytes, rest) = rest.split_at(2);
    let output_index = u32::from_le_bytes(index_bytes.try_into().unwrap());
    let length = usize::from(u16::from_le_bytes(length_bytes.try_into().unwrap()));
    let (script_bytes, beef) = rest.split_at(length.min(rest.len()));

    let definition_type = match (shape >> 1) & 0x03 {
        0 => DefinitionType::Basket,
        1 => DefinitionType::Protocol,
        _ => DefinitionType::Certificate,
    };
    let parsed = Beef::from_binary(beef).ok();
    let mut txid = to_hex(txid_bytes);
    if shape & 0x08 == 0 {
        if let Some(id) = parsed
            .as_ref()
            .and_then(|b| b.txs().last())
            .map(|entry| entry.id())
        {
            txid = id;
        }
    }
    let mut script = to_hex(script_bytes);
    if shape & 0x20 == 0 {
        if let Some(found) = parsed
            .as_ref()
            .and_then(|b| b.find_txid(txid.parse().ok()?))
            .and_then(|entry| entry.tx())
            .and_then(|tx| tx.outputs().get(output_index as usize))
        {
            script = found.locking_script.to_hex();
        }
    }
    if shape & 0x10 != 0 {
        txid = txid.to_ascii_uppercase();
        script = script.to_ascii_uppercase();
    }

    // The record's own definition is a claim the doors do not read: its type
    // alone is used, to name the token's decoder.
    let definition: DefinitionData = match definition_type {
        DefinitionType::Basket => BasketDefinitionData::new("b", "n").into(),
        DefinitionType::Protocol => {
            ProtocolDefinitionData::new(Protocol::new(SecurityLevel::App, "fuzz protocol"), "n")
                .into()
        }
        DefinitionType::Certificate => CertificateDefinitionData::new("AAAA", "n").into(),
        other => panic!("unknown variant: {other:?}"),
    };
    let record = RegistryRecord::new(
        definition,
        TokenData::with_beef(txid, output_index, 1, script, beef.to_vec()),
    );
    let client = RegistryClient::new(wallet(), RegistryClientConfig::new());
    let _ = if shape & 0x01 == 0 {
        futures::executor::block_on(client.revoke_own_registry_entry(&record)).map(|_| ())
    } else {
        futures::executor::block_on(
            client.update_definition(&record, BasketDefinitionData::new("b", "n").into()),
        )
        .map(|_| ())
    };
});
