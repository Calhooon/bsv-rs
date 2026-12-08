#![no_main]
//! `MerklePath` (BRC-74 BUMP) on arbitrary bytes: the binary and hex parsers,
//! then every walk a parsed path offers (each leaf's root, `combine` with
//! itself, `trim`, `contains`). The assertion is that each returns; the
//! target also checks a round trip: a parsed path's bytes parse again, to the
//! same bytes and the same root for each txid; and that the standalone reader
//! is the BEEF reader's BUMP decoder (bsv-rs#167;
//! `tests/merkle_path_two_readers_agree.rs`): the bytes wrapped as a
//! one-BUMP BEEF are accepted when the parse accepts them, to the same bytes
//! taken, levels and root, and refused otherwise with the same refusal, its
//! offset the BEEF's less the five bytes of its header, in the words of a
//! BUMP read alone (`invalid BUMP at byte N: Reason`). And the TSC proof
//! door (#101): the input read as a txid, an index, a height and nodes, the
//! door's answer a path whose own bytes read back, holding the txid, its
//! structural root computed and its named root that root or the step rule's
//! refusal (BRC-240 section 3.2), or a `MerklePathError`, never a panic.
use bsv_rs::primitives::Reader;
use bsv_rs::transaction::{Beef, BeefStream, Element, MerkleHash, MerklePath, Txid};
use libfuzzer_sys::fuzz_target;

#[path = "support/parse_budget_law.rs"]
mod parse_budget_law;

/// The BEEF header the BUMP is wrapped in: the V1 word and a count of one.
const HEADER: [u8; 5] = [0x01, 0x00, 0xbe, 0xef, 0x01];

/// A BEEF refusal's text in the words of a BUMP read alone (`invalid BUMP
/// at byte N`), its offset moved back by `less` bytes.
fn moved(text: &str, less: u64) -> String {
    const AT: &str = "invalid BEEF at byte ";
    let Some(i) = text.find(AT) else {
        return text.to_string();
    };
    let rest = &text[i + AT.len()..];
    let Some((offset, reason)) = rest.split_once(": ") else {
        return text.to_string();
    };
    let offset: u64 = offset.parse().expect("an offset");
    format!("invalid BUMP at byte {}: {reason}", offset - less)
}

fn both_readers_agree(data: &[u8]) {
    let mut reader = Reader::new(data);
    let alone = MerklePath::from_reader(&mut reader);
    let mut wrapped = HEADER.to_vec();
    wrapped.extend_from_slice(data);
    let bump = match BeefStream::new(wrapped.as_slice()).next() {
        Some(Ok(Element::Bump(bump))) => bump,
        Some(Err(e)) => {
            let text = alone
                .expect_err("the BEEF reader refuses the BUMP")
                .to_string();
            assert_eq!(
                text.split_once("error: ").map(|(_, t)| t),
                Some(moved(&e.to_string(), HEADER.len() as u64).as_str())
            );
            return;
        }
        other => panic!("a BEEF of one BUMP leads with it: {other:?}"),
    };
    let used = bump.wire_len as usize;
    let mut whole = HEADER.to_vec();
    whole.extend_from_slice(&data[..used]);
    whole.push(0);
    match (alone, Beef::from_binary(&whole)) {
        (Ok(path), Ok(beef)) => {
            assert_eq!(reader.position(), used, "the bytes taken");
            assert_eq!(path.block_height, beef.bumps()[0].block_height);
            assert_eq!(path.path, beef.bumps()[0].path, "the levels");
            let root = MerkleHash::from_wire_bytes(bump.root);
            // The structural root (no named subject, so no BRC-240 3.2 step
            // check) is the stream's optimistic root; both readers fold it the
            // same way. A named subject's own-path fold additionally applies the
            // step rule, so it gives that same root or refuses a step that
            // decodes as a transaction (`tests/merkle_path_step_rule.rs`); it
            // never hands back another root.
            assert_eq!(
                path.compute_root(None).ok(),
                Some(root),
                "the structural root"
            );
            for leaf in &path.path[0] {
                if let Some(hash) = leaf.hash() {
                    let txid = Txid::from_wire_bytes(*hash.as_wire_bytes());
                    match path.compute_root(Some(txid)) {
                        Ok(named) => assert_eq!(named, root),
                        Err(e) => assert!(
                            e.to_string().contains("step decodes as a transaction"),
                            "a named fold refuses only a decoding own-path step: {e}"
                        ),
                    }
                }
            }
        }
        (Err(a), Err(b)) => {
            let a = a
                .to_string()
                .split_once("error: ")
                .map(|(_, t)| t.to_string());
            let b = b
                .to_string()
                .split_once("error: ")
                .map(|(_, t)| moved(t, HEADER.len() as u64));
            // A BUMP whose block height exceeds a `u32` cannot be held as a
            // `MerklePath` and is refused by the standalone reader at that bound
            // (`RootNotCarried`); the whole-BEEF reader holds the height as read
            // and, when such a BUMP's own-path step also decodes as a
            // transaction, names the step (`StepIsTransaction`) before the
            // height is narrowed. Both refuse; the words differ only in this
            // pair (bsv-rs#167, BRC-240 section 3.2).
            let documented = a.as_deref().is_some_and(|t| t.contains("RootNotCarried"))
                && b.as_deref()
                    .is_some_and(|t| t.contains("StepIsTransaction"));
            assert!(
                documented || a == b,
                "the readers refuse differently: {a:?} / {b:?}"
            );
        }
        (a, b) => panic!("the readers disagree: {a:?} / {b:?}"),
    }
}

/// `MerklePath::from_tsc_proof` on the input: bytes 0-31 the txid, 32-35
/// the index, 36-39 the height (each little-endian, so the reference's
/// `0x7fffffff` bounds are crossed), then a node per 32 bytes (`*` for a
/// chunk opening with `*`), a shorter tail read as text (#101).
fn tsc_proof(data: &[u8]) {
    let (Some(txid), Some(index), Some(height)) =
        (data.get(..32), data.get(32..36), data.get(36..40))
    else {
        return;
    };
    let txid = Txid::from_wire_bytes(txid.try_into().expect("32 bytes"));
    let index = u64::from(u32::from_le_bytes(index.try_into().expect("4 bytes")));
    let height = u32::from_le_bytes(height.try_into().expect("4 bytes"));
    let nodes: Vec<String> = data[40..]
        .chunks(32)
        .map(|chunk| match chunk {
            [b'*', ..] => "*".to_string(),
            whole if whole.len() == 32 => {
                MerkleHash::from_wire_bytes(whole.try_into().expect("32 bytes")).to_string()
            }
            tail => String::from_utf8_lossy(tail).into_owned(),
        })
        .collect();
    match MerklePath::from_tsc_proof(txid, index, &nodes, height) {
        Ok(path) => {
            assert!(path.contains(txid), "the path holds its txid");
            let bytes = path.to_binary().expect("a built path writes");
            let read = MerklePath::from_binary(&bytes).expect("its bytes read back");
            assert_eq!(read.to_binary().expect("writes"), bytes);
            // A built path has a structural root (no named subject). A named
            // subject's own-path fold applies BRC-240 section 3.2: that same
            // root, or a refusal of a step that decodes as a transaction; the
            // re-read path answers the same (`tests/merkle_path_step_rule.rs`).
            path.compute_root(None)
                .expect("a built path has a structural root");
            match path.compute_root(Some(txid)) {
                Ok(root) => assert_eq!(read.compute_root(Some(txid)).ok(), Some(root)),
                Err(e) => {
                    assert!(e.to_string().contains("step decodes as a transaction"));
                    assert_eq!(
                        read.compute_root(Some(txid)).unwrap_err().to_string(),
                        e.to_string()
                    );
                }
            }
        }
        Err(bsv_rs::Error::MerklePathError(_)) => {}
        Err(other) => panic!("a TSC refusal of another kind: {other:?}"),
    }
}

fuzz_target!(|data: &[u8]| {
    // The proportional parse budget's law (#1293).
    parse_budget_law::merkle_path(data);
    tsc_proof(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = MerklePath::from_hex(text);
    }
    both_readers_agree(data);
    let Ok(path) = MerklePath::from_binary(data) else {
        return;
    };

    let bytes = path
        .to_binary()
        .expect("the path holds only states a BUMP writes (#817)");
    let again = MerklePath::from_binary(&bytes).expect("a path's own bytes parse");
    assert_eq!(
        again
            .to_binary()
            .expect("the path holds only states a BUMP writes (#817)"),
        bytes,
        "the bytes are not a fixed point"
    );
    assert_eq!(
        MerklePath::from_hex(
            &path
                .to_hex()
                .expect("the path holds only states a BUMP writes (#817)")
        )
        .map(|p| p
            .to_binary()
            .expect("the path holds only states a BUMP writes (#817)"))
        .ok(),
        Some(bytes)
    );

    let txids = path.txids();
    let _ = path.compute_root(None);
    for txid in &txids {
        let root = path.compute_root(Some(*txid));
        assert_eq!(
            root.as_ref().ok(),
            again.compute_root(Some(*txid)).as_ref().ok()
        );
        assert!(path.contains(*txid));
    }
    // Every leaf is one of the three forms a flag byte writes (#843), so
    // the path's own bytes are written with no refusal left but the level
    // count, and a txid the path does not hold is an error, never a panic.
    let _ = path.compute_root(Some(Txid::from_wire_bytes([0; 32])));
    let _ = path.compute_root(Some(Txid::from_wire_bytes([0xab; 32])));
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = text.parse::<Txid>();
        let _ = text.parse::<MerkleHash>();
    }

    let mut combined = path.clone();
    let _ = combined.combine(&again);
    let _ = combined.to_binary();
    let mut trimmed = path.clone();
    trimmed.trim();
    let _ = trimmed.to_binary();
    if let [txid, ..] = &txids[..] {
        let mut marked = path.clone();
        let _ = marked.contains_and_mark(*txid);
        let _ = marked.compute_root(Some(*txid));
    }
});
