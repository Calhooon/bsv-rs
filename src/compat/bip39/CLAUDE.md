# Rules

Reference: BIP-39 (bitcoin/bips bip-0039.mediawiki and its bip-0039 word files), then ts-stack packages/sdk/src/compat/Mnemonic.ts and go-sdk compat/bip39/.

## Secrets

1. `Mnemonic`'s `Debug` prints the count and the language, never a word (`tests/secret_debug.rs`).
2. A word not in the list is refused by its position, never the word (`tests/secret_debug.rs`).

## Reading a phrase

3. A phrase is NFKD-normalized before its words are looked up, compared with the lists in NFKD, and `to_seed` hashes the NFKD phrase and passphrase, as BIP-39 says (`tests/compat_bip39_nfkd.rs`).
4. Every list word is its own NFKC form, which makes `word_index`'s NFKC byte compare BIP-39's NFKD comparison (`tests/compat_bip39_nfkd.rs`).
5. A Japanese phrase is written with the ideographic space U+3000, as BIP-39 says, and read with either space (`tests/compat_bip39_nfkd.rs`).

## The wordlists

6. Never edit a wordlist file to make a test pass: a changed word is a changed mnemonic for every user of that language (`tests/compat_bip39_wordlist_files.rs`).
7. The nine public wordlist statics are a semver contract: name, `static`, `[&str; 2048]` (`tests/arch_public_surface_843.rs`, `tests/arch_array_constants_843dall.rs`).
8. Each wordlist file is parsed in its static's initializer, so a bad file is a build error, never a runtime panic or a lazy initialization; the files are `-text` in `.gitattributes`, since a CRLF checkout puts a CR in every line (`tests/arch_ci_lines.rs`).
