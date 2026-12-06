#![cfg(test)]

//! BIP-32 test vector 4 (#1074), moved here for the file-size ratchet; vectors 1
//! and 2 are in `bip32_tests.rs`, with the other tests of `bip32.rs`. The key at m/0H begins with a
//! zero byte, so its hardened child m/0H/1H is right only when the parent key is
//! written as the full 32 bytes of ser256 in the HMAC data
//! (0x00 || ser256(k) || ser32(i)).

use super::*;
use crate::primitives::encoding::from_hex;

const VECTOR_4_SEED: &str = "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678";

#[test]
fn test_vector_4_master_1074() {
    let seed = from_hex(VECTOR_4_SEED).unwrap();
    let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

    assert_eq!(
        master.to_string(),
        "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv"
    );
    assert_eq!(
        master.neuter().unwrap().to_string(),
        "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa"
    );
}

#[test]
fn test_vector_4_chain_m_0h_is_a_leading_zero_parent_1074() {
    let seed = from_hex(VECTOR_4_SEED).unwrap();
    let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    let child = master.derive_child(HARDENED_KEY_START).unwrap();

    assert_eq!(
        child.to_string(),
        "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G"
    );
    assert_eq!(
        child.neuter().unwrap().to_string(),
        "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m"
    );
    // The guard: the vector exercises the case only while this key's
    // leading byte is zero.
    assert_eq!(child.private_key().unwrap().to_bytes()[0], 0x00);
}

#[test]
fn test_vector_4_hardened_child_of_a_leading_zero_parent_1074() {
    let seed = from_hex(VECTOR_4_SEED).unwrap();
    let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    let expected_xprv = "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1";
    let expected_xpub = "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt";

    // By path, by two derive_child steps, and from the parsed m/0H.
    let by_path = master.derive_path("m/0H/1H").unwrap();
    let by_steps = master
        .derive_child(HARDENED_KEY_START)
        .unwrap()
        .derive_child(HARDENED_KEY_START + 1)
        .unwrap();
    let parsed_parent = ExtendedKey::from_string(
        "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
    )
    .unwrap();
    let from_parsed = parsed_parent.derive_child(HARDENED_KEY_START + 1).unwrap();

    for child in [&by_path, &by_steps, &from_parsed] {
        assert_eq!(child.to_string(), expected_xprv);
        assert_eq!(child.neuter().unwrap().to_string(), expected_xpub);
    }
}
