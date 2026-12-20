//! The conformance corpus is read at the tree CI pins, or refused in one line.
//!
//! `tests/conformance_corpus.pin` names the ts-stack commit the workflows check the corpus out
//! at and git's id of that commit's `conformance` tree. The corpus is judged by its tree, its
//! path resolved before it is judged (a relative one from the crate's folder, where cargo runs
//! a test): a folder inside a git checkout by the tree its checkout's commit holds there, and
//! then by whether a file of it is changed or added in place (so a later commit whose corpus
//! is the same is taken, and an edit is refused); a copy outside git (an archive of the
//! commit) by the tree id this file computes from its files as git does. Each refusal names
//! both trees, and both commits where there are two. Before this check a corpus at another
//! commit was counted, and the count pin failed with a total that looked like a change of the
//! corpus (5,116 vectors read where the pin holds 5,122; found by test runs of 2026-12-19).
#![allow(dead_code)] // Each test that includes this file uses a part of it.

use std::path::Path;
use std::process::Command;

use bsv_rs::primitives::hash::sha1;
use bsv_rs::primitives::to_hex;

/// The pin as `tests/conformance_corpus.pin` holds it.
pub(crate) struct Pin {
    /// The ts-stack commit, 40 hex digits.
    pub(crate) commit: String,
    /// Git's id of that commit's `conformance` tree, 40 hex digits.
    pub(crate) tree: String,
}

/// Reads a pin file's text: a `commit` line and a `tree` line, each 40 lowercase hex digits.
pub(crate) fn parse_pin(text: &str) -> Result<Pin, String> {
    let value = |key: &str| -> Result<String, String> {
        let found: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix(key))
            .filter_map(|rest| rest.strip_prefix(' '))
            .collect();
        match found.as_slice() {
            [one]
                if one.len() == 40
                    && one
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                Ok((*one).to_owned())
            }
            _ => Err(format!(
                "tests/conformance_corpus.pin holds no one `{key}` line of 40 hex digits"
            )),
        }
    };
    Ok(Pin {
        commit: value("commit")?,
        tree: value("tree")?,
    })
}

/// The pin of this tree.
pub(crate) fn pin() -> Pin {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance_corpus.pin");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{} cannot be read: {e}", path.display()));
    parse_pin(&text).unwrap_or_else(|e| panic!("{e}"))
}

/// One git command in `dir`, its standard output trimmed, or `None` when git is absent or
/// refuses. The variables that point git at another repository are taken out.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// A git checkout's view of a corpus folder: the commit, the tree that commit holds at the
/// folder, and a file of the folder changed or added in place, the one git lists at its top
/// (or `None`).
pub(crate) struct Checkout {
    pub(crate) commit: String,
    pub(crate) tree: String,
    pub(crate) changed: Option<String>,
}

/// The checkout that tracks `dir`'s `META.json`, or `None` when `dir` is no part of a git
/// checkout (a folder beside a repository's files, or with no git at all).
pub(crate) fn checkout(dir: &Path) -> Option<Checkout> {
    git(dir, &["ls-files", "--error-unmatch", "META.json"])?;
    let status = git(
        dir,
        &["status", "--porcelain", "--untracked-files=all", "--", "."],
    )?;
    Some(Checkout {
        commit: git(dir, &["rev-parse", "HEAD"])?,
        tree: git(dir, &["rev-parse", "HEAD:./"])?,
        changed: status.lines().next().map(|line| line.trim().to_owned()),
    })
}

/// A git object's id: the SHA-1 of its header and body.
fn object_id(kind: &str, body: &[u8]) -> [u8; 20] {
    let mut bytes = format!("{kind} {}\0", body.len()).into_bytes();
    bytes.extend_from_slice(body);
    sha1(&bytes)
}

#[cfg(unix)]
fn file_mode(meta: &std::fs::Metadata) -> &'static str {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o100 == 0 {
        "100644"
    } else {
        "100755"
    }
}

#[cfg(not(unix))]
fn file_mode(_meta: &std::fs::Metadata) -> &'static str {
    "100644"
}

/// One entry of a git tree: the name git sorts by (a folder's with a `/` after it), the mode,
/// the name and the object's id.
type TreeEntry = (Vec<u8>, &'static str, Vec<u8>, [u8; 20]);

/// Git's id of the tree `dir`'s files make, read from the files alone: a file by its bytes
/// and its user execute bit, a link by its target, a folder by its own tree, and a folder
/// that holds no file left out, as git holds none. `None` for a folder with no file.
pub(crate) fn tree_id(dir: &Path) -> std::io::Result<Option<[u8; 20]>> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_string_lossy()
            .into_owned()
            .into_bytes();
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            let id = object_id("blob", target.to_string_lossy().as_bytes());
            entries.push((name.clone(), "120000", name, id));
        } else if meta.is_dir() {
            if let Some(id) = tree_id(&entry.path())? {
                let mut key = name.clone();
                key.push(b'/');
                entries.push((key, "40000", name, id));
            }
        } else {
            let id = object_id("blob", &std::fs::read(entry.path())?);
            entries.push((name.clone(), file_mode(&meta), name, id));
        }
    }
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort();
    let mut body = Vec::new();
    for (_, mode, name, id) in &entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(id);
    }
    Ok(Some(object_id("tree", &body)))
}

/// Why the corpus at `dir` is not the pinned one, in one line, or `None` when it is.
pub(crate) fn refusal(dir: &Path, pin: &Pin) -> Option<String> {
    let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let dir = resolved.as_path();
    if let Some(Checkout {
        commit,
        tree,
        changed,
    }) = checkout(dir)
    {
        if tree != pin.tree {
            return Some(format!(
                "the conformance corpus at {} is ts-stack {commit}, whose conformance tree is \
                 {tree}; CI pins ts-stack {}, whose conformance tree is {}: check that commit \
                 out, or point BSV_CONFORMANCE_DIR at a copy of it",
                dir.display(),
                pin.commit,
                pin.tree
            ));
        }
        return changed.map(|file| {
            format!(
                "the conformance corpus at {} is ts-stack {commit} with a file changed or added \
                 in place ({file}); CI pins ts-stack {}, whose conformance tree is {}: restore \
                 the folder, or point BSV_CONFORMANCE_DIR at a copy of that commit",
                dir.display(),
                pin.commit,
                pin.tree
            )
        });
    }
    let tree = match tree_id(dir) {
        Ok(Some(id)) => to_hex(&id),
        Ok(None) => "none (no file)".to_owned(),
        Err(e) => format!("unreadable ({e})"),
    };
    (tree != pin.tree).then(|| {
        format!(
            "the conformance corpus at {} is no git checkout and its tree is {tree}; CI pins \
             ts-stack {}, whose conformance tree is {}: point BSV_CONFORMANCE_DIR at a copy of \
             that commit",
            dir.display(),
            pin.commit,
            pin.tree
        )
    })
}

/// Panics with the one line when the corpus at `dir` is not the pinned one. The verdict is
/// reached once a process: every test of a binary reads the one corpus.
pub(crate) fn require(dir: &Path) {
    static VERDICT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    if let Some(line) = VERDICT.get_or_init(|| refusal(dir, &pin())) {
        panic!("{line}");
    }
}
