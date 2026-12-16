# Rules

## Reading a lookup output

1. Both `ls_identity` parsers decode a token lock-before alone, a lock-after token skipped;
   held by `tests/identity_lock_position_537.rs`.
2. Both parsers run the reference's `parseEvidence` before they read an output; held by
   `tests/identity_evidence_730.rs`. Its answers over cut, flipped and lengthened BEEFs stay
   the ones pinned by count and digest; held by `src/identity/evidence_subject_1328_tests.rs`.
3. Both parsers run the record checks the reference's discovery runs on a revelation token
   before they authenticate it; held by `tests/identity_certificate_record_553.rs`.
4. On a looked-up record a resolve door shows a certifier's badge only when the record's
   certifier is `DEFAULT_SOCIALCERT_CERTIFIER` and the certificate verifies as that key's; held by
   `tests/identity_certifier_anchor_1118s.rs`.

## Questions and doors

5. `IdentityClient::query` refuses, before the network, a question the reference overlay
   refuses whole, in its words; held by `tests/identity_query_bounds_756.rs`.
6. The by-key, attribute and discovery doors refuse, before any host is asked, what the
   reference's wallet door refuses; held by `tests/identity_door_args_818b.rs`.
7. `publicly_reveal_attributes` checks the fields and verifies the master certificate before
   it calls the wallet; held by `tests/identity_reveal_verifies_307.rs`.
8. The revocation follows the reference's `revokeCertificateRevelation` step by step, in its
   words; held by `tests/identity_revocation_checks_327.rs`.

## Contacts

9. A stored contact is decoded lock-before alone and authenticated as the reference's
   contacts manager authenticates it before decrypt; held by
   `tests/identity_contacts_lock_position_537.rs` and
   `tests/identity_contacts_envelope_544.rs`. A token of the 0.8 form, which carries no
   signature, is decrypted only when its key is this wallet's own; held by
   `tests/contacts_legacy_reader_1096.rs`.
10. A listed read of the contacts manager writes its refusal through `Error::decline_or`, so a
    `BeefResourceLimit` comes back as it came; held by `tests/contacts_decline_kept_1390.rs`.
11. A token input is signed through the shared `wallet::pushdrop::sign`, the reference's
    request shape; held by `tests/identity_spend_witness.rs`.
12. `Contact`'s and the crate-private `ContactRecord`'s `Debug` print the name, the notes and the
    metadata as `<N bytes>` and the tags as `<N items>`, never their text (the contacts manager
    encrypts the record before it stores it), and `IdentityQuery`'s `attributes` print each name
    beside `<redacted>`; held by `tests/secret_debug.rs`, `tests/secret_debug_content_1671.rs`
    (`a_contact_prints_its_name_as_a_length_and_its_tags_as_a_count_1671`) and
    `src/identity/contacts_record.rs` (`a_contact_record_prints_its_name_and_metadata_as_lengths_1671`).

Reference: `~/bsv/ts-stack` at the pin, its sdk's `IdentityClient.ts` and `ContactsManager.ts`.
