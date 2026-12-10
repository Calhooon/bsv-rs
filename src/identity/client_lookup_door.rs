//! The two `ls_identity` parsers run on one lookup output, for the door
//! `identity::lookup_output_parsers_for_test` (`internal-test-doors`, no part
//! of the API): the fuzz target `fuzz_identity_lookup_output` holds that both
//! skip, admit or refuse the same output alike (#1328).

use super::{
    IdentityClient, IdentityClientConfig, OutputListItem, ProtoWallet, Result,
    VerifiableCertificate,
};

/// What `parse_output_to_certificate` (its certificate alone) and
/// `parse_output_to_verifiable_certificate` answer for the output at
/// `output_index` of `beef`, read by a client over the anyone wallet with
/// the default configuration and no txid hint.
pub(in crate::identity) fn both_parsers(
    beef: &[u8],
    output_index: u32,
) -> (
    Result<Option<VerifiableCertificate>>,
    Result<Option<VerifiableCertificate>>,
) {
    let client = IdentityClient::new(ProtoWallet::anyone(), IdentityClientConfig::default());
    let output = OutputListItem::new(beef.to_vec(), output_index);
    let revealed = futures::executor::block_on(client.parse_output_to_certificate(&output))
        .map(|read| read.map(|revealed| revealed.certificate));
    let verifiable =
        futures::executor::block_on(client.parse_output_to_verifiable_certificate(&output));
    (revealed, verifiable)
}

#[cfg(test)]
mod tests {
    use super::both_parsers;

    const BEEF: &[u8] =
        include_bytes!("../../fuzz/corpus/fuzz_identity_lookup_output/revelation-beef");

    // The door answers what both parsers answer: the seed's revelation,
    // admitted by both as one certificate, and the same BEEF at an index
    // past its one output, skipped by both.
    #[test]
    fn the_lookup_output_door_reads_a_seed_revelation_1328() {
        let (revealed, verifiable) = both_parsers(&BEEF[1..], 0);
        let revealed = revealed.unwrap().expect("the revelation is admitted");
        let verifiable = verifiable.unwrap().expect("the revelation is admitted");
        assert_eq!(
            revealed.certificate.to_binary(true).unwrap(),
            verifiable.certificate.to_binary(true).unwrap()
        );
        assert_eq!(revealed.keyring, verifiable.keyring);
        let (revealed, verifiable) = both_parsers(&BEEF[1..], 1);
        assert!(matches!(revealed, Ok(None)));
        assert!(matches!(verifiable, Ok(None)));
    }
}
