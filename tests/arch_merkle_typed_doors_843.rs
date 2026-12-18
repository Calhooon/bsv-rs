//! The typed merkle leaf stays typed (#843): a census read from the source,
//! as the other `arch_*` rules are, beside the `compile_fail` doc tests on
//! `MerkleHash` and `MerklePathLeaf` (which hold what a caller's code can no
//! longer write). Five claims, each no wider than what it reads:
//!
//! 1. `src/transaction/merkle_node.rs` declares `MerklePathLeaf` with exactly
//!    the fields `offset: u64` and `node: MerkleNode`, `MerkleNode` with
//!    exactly the variants `Txid(Txid)`, `Hash(MerkleHash)` and `Duplicate`
//!    under `#[non_exhaustive]`, and `MerkleHash` as 32 private bytes.
//! 2. Each `MerklePath` door that takes or gives a transaction id is written
//!    with `Txid`, and `compute_root` returns a `MerkleHash`
//!    ([`DOORS`], each signature whole).
//! 3. No file under `src/` converts between `Txid` and `MerkleHash` by a
//!    trait (`From`, `PartialEq`, `PartialOrd`, `AsRef`, `Borrow`), nor builds
//!    a `MerkleHash` from bare bytes by `From`: a root handed where a
//!    transaction id is wanted does not compile.
//! 4. No door of the merkle files takes a txid or a hash as text: no
//!    parameter named `txid`, `hash` or `root` typed `&str` or `String`
//!    there, `MerkleHash::from_hex` and `hex` readers aside.
//! 5. `ChainTracker::is_valid_root_for_height` keeps its root as `&str`
//!    (decided with the typed leaf: the reference's shape).
//!
//! Not seen: a door spelled through a generic (`impl AsRef<str>`), a
//! conversion made by a macro, a parameter of another name.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{code_tokens, joined, sources, Source};

const NODE: &str = "src/transaction/merkle_node.rs";

/// Claim 1: the three declarations, each as its tokens joined by one space.
const DECLARATIONS: &[&str] = &[
    "pub struct MerklePathLeaf { pub offset : u64 , pub node : MerkleNode , }",
    "# [ non_exhaustive ] pub enum MerkleNode { Txid ( Txid ) , Hash ( MerkleHash ) , Duplicate , }",
    "pub struct MerkleHash ( [ u8 ; 32 ] ) ;",
];

/// Claim 2: `(file, signature)`.
const DOORS: &[(&str, &str)] = &[
    (
        "src/transaction/merkle_path.rs",
        "pub fn from_coinbase_txid ( txid : Txid , height : u32 ) - > Self",
    ),
    (
        "src/transaction/merkle_path.rs",
        "pub fn compute_root ( & self , txid : Option < Txid > ) - > Result < MerkleHash >",
    ),
    (
        "src/transaction/merkle_path.rs",
        "pub fn contains ( & self , txid : Txid ) - > bool",
    ),
    (
        "src/transaction/merkle_path.rs",
        "pub fn contains_and_mark ( & mut self , txid : Txid ) - > bool",
    ),
    (
        "src/transaction/merkle_path.rs",
        "pub fn txids ( & self ) - > Vec < Txid >",
    ),
    (
        "src/transaction/merkle_path_verify.rs",
        "pub async fn verify ( & self , txid : Txid , tracker : & dyn ChainTracker ) - > Result < bool >",
    ),
    (
        NODE,
        "pub fn new ( offset : u64 , hash : MerkleHash ) - > Self",
    ),
    (
        NODE,
        "pub fn new_txid ( offset : u64 , txid : Txid ) - > Self",
    ),
];

/// Claim 3: the trait conversions between the two 32-byte types.
const CONVERSIONS: &[&str] = &[
    "From < Txid > for MerkleHash",
    "From < MerkleHash > for Txid",
    "From < [ u8 ; 32 ] > for MerkleHash",
    "PartialEq < Txid > for MerkleHash",
    "PartialEq < MerkleHash > for Txid",
    "PartialOrd < Txid > for MerkleHash",
    "PartialOrd < MerkleHash > for Txid",
    "AsRef < Txid > for MerkleHash",
    "AsRef < MerkleHash > for Txid",
    "Borrow < Txid > for MerkleHash",
    "Borrow < MerkleHash > for Txid",
];

/// Claim 4: a text parameter of these names in a merkle file.
const TEXT_PARAMETERS: &[&str] = &[
    "txid : & str",
    "txid : String",
    "txid : Option < & str >",
    "hash : & str",
    "hash : String",
    "root : & str",
    "root : String",
];

/// Claim 5: the tracker's door, in `src/transaction/chain_tracker.rs`.
const TRACKER: &str =
    "async fn is_valid_root_for_height ( & self , root : & str , height : u32 , )";

fn spaced(text: &str) -> String {
    joined(&arch_support::scan_tokens_with_attributes(text))
}

fn merkle_file(path: &str) -> bool {
    path.starts_with("src/transaction/merkle_") && !path.ends_with("_tests.rs")
}

/// Every refusal of the five claims over `all`.
fn refusals(all: &[Source]) -> Vec<String> {
    let mut out = Vec::new();
    let text_of = |path: &str| {
        all.iter()
            .find(|s| s.path == path)
            .map(|s| spaced(&s.text))
            .unwrap_or_default()
    };
    let node = text_of(NODE);
    for declaration in DECLARATIONS {
        if !node.contains(declaration) {
            out.push(format!(
                "{NODE}: `{declaration}` is not declared so (#843: a leaf is an offset and one node)"
            ));
        }
    }
    for (file, door) in DOORS {
        if !text_of(file).contains(door) {
            out.push(format!(
                "{file}: `{door}` is not written so (#843: the door takes or gives a typed id)"
            ));
        }
    }
    for source in all {
        let code = joined(&code_tokens(&source.text, false));
        for conversion in CONVERSIONS {
            if code.contains(conversion) {
                out.push(format!(
                    "{}: `impl {conversion}`: a root and a transaction id do not convert by a trait (#843)",
                    source.path
                ));
            }
        }
        if merkle_file(&source.path) {
            for parameter in TEXT_PARAMETERS {
                if code.contains(parameter) {
                    out.push(format!(
                        "{}: a parameter `{parameter}`: the text doors are gone (#843); take a `Txid` or a `MerkleHash`",
                        source.path
                    ));
                }
            }
        }
    }
    if !text_of("src/transaction/chain_tracker.rs").contains(TRACKER) {
        out.push(format!(
            "src/transaction/chain_tracker.rs: `{TRACKER}` is not written so (#843: the tracker keeps its root as text)"
        ));
    }
    out
}

#[test]
fn the_merkle_leaf_and_its_doors_are_typed_843() {
    let found = refusals(&sources());
    assert!(found.is_empty(), "{}", found.join("\n"));
}

fn planted(path: &str, text: &str) -> Source {
    Source {
        path: path.to_string(),
        text: text.to_string(),
    }
}

/// Each refusal shown on the tree with one file's text changed.
#[test]
fn the_rule_refuses_each_case_on_a_planted_text_843() {
    let tree = sources();
    let with = |path: &str, change: &dyn Fn(&str) -> String| -> Vec<String> {
        let mut all: Vec<Source> = tree.iter().map(|s| planted(&s.path, &s.text)).collect();
        match all.iter_mut().find(|s| s.path == path) {
            Some(source) => source.text = change(&source.text),
            None => all.push(planted(path, &change(""))),
        }
        refusals(&all)
    };
    let one = |path: &str, change: &dyn Fn(&str) -> String, needle: &str| {
        let found = with(path, change);
        assert!(
            found.len() == 1 && found[0].contains(needle),
            "{path}: expected one refusal naming `{needle}`, got {found:#?}"
        );
    };

    // Claim 1: a third field, a fourth variant, the attribute gone, public bytes.
    one(
        NODE,
        &|t| {
            t.replace(
                "    pub node: MerkleNode,\n}",
                "    pub node: MerkleNode,\n    pub txid: bool,\n}",
            )
        },
        "pub struct MerklePathLeaf",
    );
    one(
        NODE,
        &|t| t.replace("    Duplicate,\n}", "    Duplicate,\n    Text(String),\n}"),
        "pub enum MerkleNode",
    );
    one(
        NODE,
        &|t| {
            t.replace(
                "#[non_exhaustive]\npub enum MerkleNode",
                "pub enum MerkleNode",
            )
        },
        "pub enum MerkleNode",
    );
    one(
        NODE,
        &|t| {
            t.replace(
                "pub struct MerkleHash([u8; 32]);",
                "pub struct MerkleHash(pub [u8; 32]);",
            )
        },
        "pub struct MerkleHash",
    );

    // Claim 2 and 4: a door put back on text.
    let found = with("src/transaction/merkle_path.rs", &|t| {
        t.replace(
            "pub fn contains(&self, txid: Txid) -> bool",
            "pub fn contains(&self, txid: &str) -> bool",
        )
    });
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].contains("pub fn contains (") && found[1].contains("txid : & str"));
    one(
        "src/transaction/merkle_path.rs",
        &|t| {
            t.replace(
                "pub fn compute_root(&self, txid: Option<Txid>) -> Result<MerkleHash>",
                "pub fn compute_root(&self, txid: Option<Txid>) -> Result<String>",
            )
        },
        "pub fn compute_root",
    );

    // Claim 3: a conversion by a trait, in any file.
    one(
        "src/transaction/planted_843.rs",
        &|_| "impl From<Txid> for MerkleHash { fn from(t: Txid) -> Self { todo!() } }".to_string(),
        "From < Txid > for MerkleHash",
    );
    one(
        "src/wallet/planted_843.rs",
        &|_| "impl PartialEq<MerkleHash> for Txid { }".to_string(),
        "PartialEq < MerkleHash > for Txid",
    );
    // A comment or a text naming one is no conversion.
    assert_eq!(
        with("src/transaction/planted_843.rs", &|_| {
            "// impl From<Txid> for MerkleHash\nconst T: &str = \"From<Txid> for MerkleHash\";"
                .to_string()
        }),
        <[std::string::String; 0]>::default()
    );

    // Claim 5: the tracker's root typed.
    one(
        "src/transaction/chain_tracker.rs",
        &|t| t.replace("root: &str,", "root: MerkleHash,"),
        "is_valid_root_for_height",
    );
}
