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
//! Bit 6 of byte 0 selects the listing door instead (#1164):
//! `list_own_registry_entries` over a wallet whose listOutputs answers one
//! output, the txid and index above of 1 satoshi under the locking script,
//! with the rest as the listing's BEEF (the wallet's other calls the
//! `ProtoWallet`'s), then `revoke_own_registry_entry` of each record it
//! returns.
//!
//! The assertion: each door returns, never panics; and every record the
//! listing returns passes the revoke door's authentication step, its re-derivation
//! from its own BEEF (the wallet is asked for its identity key, which the
//! door asks only once that step has passed).
use async_trait::async_trait;
use bsv_rs::primitives::{to_hex, PrivateKey};
use bsv_rs::registry::{
    BasketDefinitionData, CertificateDefinitionData, DefinitionData, DefinitionType,
    ProtocolDefinitionData, RegistryClient, RegistryClientConfig, RegistryRecord, TokenData,
};
use bsv_rs::transaction::Beef;
use bsv_rs::wallet::*;
use bsv_rs::Result;
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn wallet() -> ProtoWallet {
    let mut scalar = [0u8; 32];
    scalar[31] = 9;
    ProtoWallet::new(Some(PrivateKey::from_bytes(&scalar).unwrap()))
}

/// The `ProtoWallet` of the scalar 9, its listOutputs answering `listed`,
/// its identity-key requests counted in `identity_asks`.
struct Listing {
    inner: ProtoWallet,
    listed: ListOutputsResult,
    identity_asks: Arc<AtomicUsize>,
}

macro_rules! forward {
    ($(($method:ident, $args:ty, $result:ty)),* ; $(($status:ident, $sresult:ty)),*) => {
        #[async_trait]
        impl WalletInterface for Listing {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> Result<$result> {
                WalletInterface::$method(&self.inner, args, o).await
            })*
            $(async fn $status(&self, o: Option<&str>) -> Result<$sresult> {
                WalletInterface::$status(&self.inner, o).await
            })*
            async fn get_public_key(
                &self,
                args: GetPublicKeyArgs,
                o: Option<&str>,
            ) -> Result<GetPublicKeyResult> {
                if args.identity_key {
                    self.identity_asks.fetch_add(1, Ordering::SeqCst);
                }
                WalletInterface::get_public_key(&self.inner, args, o).await
            }
            async fn list_outputs(
                &self,
                _args: ListOutputsArgs,
                _o: Option<&str>,
            ) -> Result<ListOutputsResult> {
                Ok(self.listed.clone())
            }
        }
    };
}

forward! {
    (create_signature, CreateSignatureArgs, CreateSignatureResult),
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (reveal_counterparty_key_linkage, WalletRevealCounterpartyArgs, RevealCounterpartyKeyLinkageResult),
    (reveal_specific_key_linkage, WalletRevealSpecificArgs, RevealSpecificKeyLinkageResult),
    (create_action, CreateActionArgs, CreateActionResult),
    (sign_action, SignActionArgs, SignActionResult),
    (abort_action, AbortActionArgs, AbortActionResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (prove_certificate, ProveCertificateArgs, ProveCertificateResult),
    (relinquish_certificate, RelinquishCertificateArgs, RelinquishCertificateResult),
    (discover_by_identity_key, DiscoverByIdentityKeyArgs, DiscoverCertificatesResult),
    (discover_by_attributes, DiscoverByAttributesArgs, DiscoverCertificatesResult),
    (get_header_for_height, GetHeaderArgs, GetHeaderResult);
    (is_authenticated, AuthenticatedResult),
    (wait_for_authentication, AuthenticatedResult),
    (get_height, GetHeightResult),
    (get_network, GetNetworkResult),
    (get_version, GetVersionResult)
}

/// The listing door (#1164): the one output listed under `beef`, every
/// record returned then revoked, each passing the revoke door's
/// authentication step.
fn listing_door(
    definition_type: DefinitionType,
    txid: &str,
    output_index: u32,
    script: &[u8],
    beef: &[u8],
) {
    let Ok(outpoint) = Outpoint::from_string(&format!("{txid}.{output_index}")) else {
        return;
    };
    let listed = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef.to_vec()),
        outputs: vec![WalletOutput {
            outpoint,
            satoshis: 1,
            locking_script: Some(script.to_vec()),
            spendable: true,
            tags: None,
            labels: None,
            custom_instructions: None,
        }],
    };
    let identity_asks = Arc::new(AtomicUsize::new(0));
    let client = RegistryClient::new(
        Listing {
            inner: wallet(),
            listed,
            identity_asks: Arc::clone(&identity_asks),
        },
        RegistryClientConfig::new(),
    );
    let Ok(records) =
        futures::executor::block_on(client.list_own_registry_entries(definition_type))
    else {
        return;
    };
    for record in &records {
        let before = identity_asks.load(Ordering::SeqCst);
        let answer = futures::executor::block_on(client.revoke_own_registry_entry(record));
        assert!(
            identity_asks.load(Ordering::SeqCst) > before,
            "a listed record failed the revoke door's authentication step: {answer:?}"
        );
    }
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
    if shape & 0x40 != 0 {
        let script = bsv_rs::primitives::from_hex(&script).unwrap_or_default();
        listing_door(definition_type, &txid, output_index, &script, beef);
        return;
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
    // A record's txid is a `Txid` (#843): a text that is none names no record.
    let Ok(txid) = txid.parse() else {
        return;
    };
    let record = RegistryRecord::new(
        definition,
        TokenData::with_beef(txid, output_index, 1, script, beef.to_vec().into()),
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
