//! BIP-39 Mnemonic implementation.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::hash::{pbkdf2_sha512, sha256};
use crate::{Error, Result};
use unicode_normalization::UnicodeNormalization;

use super::wordlists;

/// Supported word counts for BIP-39 mnemonics.
///
/// Each word count corresponds to a specific entropy size:
/// - 12 words = 128 bits entropy
/// - 15 words = 160 bits entropy
/// - 18 words = 192 bits entropy
/// - 21 words = 224 bits entropy
/// - 24 words = 256 bits entropy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordCount {
    /// 12-word mnemonic (128 bits entropy)
    Words12,
    /// 15-word mnemonic (160 bits entropy)
    Words15,
    /// 18-word mnemonic (192 bits entropy)
    Words18,
    /// 21-word mnemonic (224 bits entropy)
    Words21,
    /// 24-word mnemonic (256 bits entropy)
    Words24,
}

impl WordCount {
    /// Returns the entropy size in bytes for this word count.
    #[must_use]
    pub fn entropy_bytes(self) -> usize {
        match self {
            WordCount::Words12 => 16, // 128 bits
            WordCount::Words15 => 20, // 160 bits
            WordCount::Words18 => 24, // 192 bits
            WordCount::Words21 => 28, // 224 bits
            WordCount::Words24 => 32, // 256 bits
        }
    }

    /// Returns the number of words for this word count.
    #[must_use]
    pub fn word_count(self) -> usize {
        match self {
            WordCount::Words12 => 12,
            WordCount::Words15 => 15,
            WordCount::Words18 => 18,
            WordCount::Words21 => 21,
            WordCount::Words24 => 24,
        }
    }

    /// Returns the checksum size in bits for this word count.
    #[must_use]
    pub fn checksum_bits(self) -> usize {
        self.entropy_bytes() * 8 / 32
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::compat::Language;
/// Supported languages for BIP-39 wordlists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Language {
    /// Chinese Simplified wordlist
    ChineseSimplified,
    /// Chinese Traditional wordlist
    ChineseTraditional,
    /// Czech wordlist
    Czech,
    /// English wordlist (default)
    #[default]
    English,
    /// French wordlist
    French,
    /// Italian wordlist
    Italian,
    /// Japanese wordlist
    Japanese,
    /// Korean wordlist
    Korean,
    /// Spanish wordlist
    Spanish,
}
}

impl Language {
    /// Returns the wordlist for this language.
    fn wordlist(self) -> &'static [&'static str; 2048] {
        match self {
            Language::ChineseSimplified => &wordlists::CHINESE_SIMPLIFIED,
            Language::ChineseTraditional => &wordlists::CHINESE_TRADITIONAL,
            Language::Czech => &wordlists::CZECH,
            Language::English => &wordlists::ENGLISH,
            Language::French => &wordlists::FRENCH,
            Language::Italian => &wordlists::ITALIAN,
            Language::Japanese => &wordlists::JAPANESE,
            Language::Korean => &wordlists::KOREAN,
            Language::Spanish => &wordlists::SPANISH,
        }
    }

    /// Returns the word separator for this language.
    ///
    /// Per BIP-39 specification, Japanese uses the ideographic space (U+3000)
    /// as the word separator. All other languages use a regular ASCII space.
    ///
    /// Note: The Go SDK uses regular space for all languages including Japanese.
    /// This implementation follows the BIP-39 spec, which specifies ideographic
    /// space for Japanese mnemonics.
    fn separator(self) -> &'static str {
        match self {
            Language::Japanese => "\u{3000}",
            _ => " ",
        }
    }

    /// Finds the index of a word in the wordlist, the two compared as BIP-39
    /// compares them, in NFKD (`bip-0039.mediawiki:86-87`; the files here are
    /// NFC, and their NFKD form is upstream's lists byte for byte). Two strings
    /// have one NFKD form exactly when they have one NFKC form, and every list
    /// word is its own NFKC form (`every_list_word_is_its_own_nfkc_form`), so
    /// the word's NFKC form is compared with the list's bytes.
    fn word_index(self, word: &str) -> Option<usize> {
        self.find_word(word).map(|(index, _)| index)
    }

    /// The index of a word in the wordlist, found as `word_index` finds it,
    /// with the list's own form of the word.
    fn find_word(self, word: &str) -> Option<(usize, &'static str)> {
        let word: String = word.nfkc().collect();
        self.wordlist()
            .iter()
            .enumerate()
            .find(|(_, listed)| **listed == word)
            .map(|(index, listed)| (index, *listed))
    }
}

/// The bits of `bytes`, each byte's most significant bit first.
fn bits_of_bytes(bytes: &[u8]) -> impl Iterator<Item = bool> + '_ {
    bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1 == 1))
}

/// The 11 bits of each word index, most significant first, one after another.
fn bits_of_indices(indices: &[usize]) -> Vec<bool> {
    let mut bits = vec![false; indices.len() * 11];
    for (slots, &index) in bits.chunks_mut(11).zip(indices) {
        for (bit, slot) in slots.iter_mut().enumerate() {
            *slot = (index >> (10 - bit)) & 1 == 1;
        }
    }
    bits
}

/// Packs `bits` into `bytes`, eight to a byte, most significant first; a byte
/// past the bits is left as it is, and bits past the bytes are not read.
fn pack_bits(bits: &[bool], bytes: &mut [u8]) {
    for (byte, chunk) in bytes.iter_mut().zip(bits.chunks(8)) {
        for (bit, &set) in chunk.iter().enumerate() {
            if set {
                *byte |= 1 << (7 - bit);
            }
        }
    }
}

/// A BIP-39 mnemonic phrase.
///
/// This struct represents a validated mnemonic phrase that can be used to
/// generate deterministic seeds for wallet derivation. Its `Debug` prints no word.
#[derive(Clone)]
pub struct Mnemonic {
    /// The individual words of the mnemonic.
    words: Vec<String>,
    /// The language of the mnemonic.
    language: Language,
}

impl Mnemonic {
    /// Generates a new random mnemonic with the specified word count.
    ///
    /// # Arguments
    ///
    /// * `word_count` - The number of words in the mnemonic
    ///
    /// # Returns
    ///
    /// A new `Mnemonic` instance with random entropy.
    ///
    /// # Errors
    ///
    /// `CryptoError` where the platform's random source refuses the draw
    /// (`failed to generate entropy: ...`).
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::{Mnemonic, WordCount};
    ///
    /// let mnemonic = Mnemonic::new(WordCount::Words12).unwrap();
    /// assert_eq!(mnemonic.words().len(), 12);
    /// ```
    pub fn new(word_count: WordCount) -> Result<Self> {
        let entropy_len = word_count.entropy_bytes();
        let mut entropy = vec![0u8; entropy_len];
        crate::primitives::random::try_fill_worded(&mut entropy, "failed to generate entropy")?;
        Self::from_entropy(&entropy)
    }

    /// Creates a mnemonic from the given entropy bytes.
    ///
    /// The entropy must be 16, 20, 24, 28, or 32 bytes (128, 160, 192, 224, or 256 bits).
    ///
    /// # Arguments
    ///
    /// * `entropy` - The entropy bytes
    ///
    /// # Returns
    ///
    /// A new `Mnemonic` instance derived from the entropy.
    ///
    /// # Errors
    ///
    /// Returns an error if the entropy length is invalid.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let entropy = [0u8; 16]; // 128 bits = 12 words
    /// let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
    /// assert_eq!(mnemonic.phrase(), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    /// ```
    pub fn from_entropy(entropy: &[u8]) -> Result<Self> {
        Self::from_entropy_with_language(entropy, Language::English)
    }

    /// Creates a mnemonic from entropy with a specific language.
    ///
    /// # Errors
    ///
    /// `Error::InvalidEntropyLength` when the entropy is not 128, 160, 192, 224 or
    /// 256 bits.
    pub fn from_entropy_with_language(entropy: &[u8], language: Language) -> Result<Self> {
        // Validate entropy length
        let entropy_bits = entropy.len() * 8;
        #[allow(
            unknown_lints,
            clippy::manual_is_multiple_of,
            reason = "the `%` form as written; `unknown_lints` for a Clippy older than the lint"
        )]
        if !(128..=256).contains(&entropy_bits) || entropy_bits % 32 != 0 {
            return Err(Error::InvalidEntropyLength {
                expected: "128, 160, 192, 224, or 256 bits".to_string(),
                actual: entropy_bits,
            });
        }

        // Calculate checksum
        let hash = sha256(entropy);
        let checksum_bits = entropy_bits / 32;

        // Convert entropy + checksum to words
        // We need to work with bits, combining entropy and checksum bits
        let total_bits = entropy_bits + checksum_bits;
        let word_count = total_bits / 11;

        let wordlist = language.wordlist();
        let mut words = Vec::with_capacity(word_count);

        // Build a bit stream from entropy + checksum
        // Each word is 11 bits, mapping to an index 0-2047
        let mut stream = bits_of_bytes(entropy).chain(bits_of_bytes(&hash));
        for _ in 0..word_count {
            let mut index: usize = 0;
            for bit in 0..11 {
                if stream.next() == Some(true) {
                    index |= 1 << (10 - bit);
                }
            }
            #[allow(
                clippy::indexing_slicing,
                reason = "an index of 11 bits is below the wordlist's 2048 words"
            )]
            let word = wordlist[index];
            words.push(word.to_string());
        }

        Ok(Self { words, language })
    }

    /// Parses a mnemonic phrase string.
    ///
    /// The phrase is validated for correct word count, valid words, and correct checksum.
    ///
    /// # Arguments
    ///
    /// * `phrase` - The mnemonic phrase as a space-separated string
    ///
    /// # Returns
    ///
    /// A validated `Mnemonic` instance.
    ///
    /// # Errors
    ///
    /// Returns an error if the phrase is invalid.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
    /// assert!(mnemonic.is_valid());
    /// ```
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        Self::from_phrase_with_language(phrase, Language::English)
    }

    /// Parses a mnemonic phrase with a specific language.
    ///
    /// The phrase is NFKD-normalized before it is split and its words looked
    /// up, so it reads the same in any normal form (NFC, NFD, NFKC, NFKD), and
    /// Japanese reads with the ideographic space U+3000 or an ASCII space (NFKD
    /// maps the one to the other). The words kept, and so [`Mnemonic::phrase`],
    /// are the wordlist's own (NFC), whatever form the phrase was read in.
    ///
    /// # Errors
    ///
    /// `Error::InvalidMnemonic` for a word count other than 12, 15, 18, 21 or 24,
    /// and for a checksum that does not match (`invalid checksum`);
    /// `Error::InvalidMnemonicWord` for a word not in the language's wordlist,
    /// named by its position, never by its text.
    pub fn from_phrase_with_language(phrase: &str, language: Language) -> Result<Self> {
        // Split into words, handling multiple spaces
        let words: Vec<String> = phrase
            .nfkd_normalize()
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();

        // Validate word count
        let word_count = words.len();
        if word_count != 12
            && word_count != 15
            && word_count != 18
            && word_count != 21
            && word_count != 24
        {
            return Err(Error::InvalidMnemonic(format!(
                "invalid word count: {word_count}, expected 12, 15, 18, 21, or 24"
            )));
        }

        // Validate each word exists in wordlist and get indices
        let mut indices = Vec::with_capacity(word_count);
        let mut listed = Vec::with_capacity(word_count);
        for (position, word) in words.iter().enumerate() {
            match language.find_word(word) {
                Some((idx, listed_word)) => {
                    indices.push(idx);
                    listed.push(listed_word.to_string());
                }
                None => return Err(super::redact::unknown_word(position, word_count, language)),
            }
        }
        let words = listed;

        let mnemonic = Self { words, language };

        // Validate checksum
        if !mnemonic.validate_checksum(&indices)? {
            return Err(Error::InvalidMnemonic("invalid checksum".to_string()));
        }

        Ok(mnemonic)
    }

    /// Validates the checksum of the mnemonic.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the return type is kept: this lint's rewrite changes the function's mutants (#1363)"
    )]
    fn validate_checksum(&self, indices: &[usize]) -> Result<bool> {
        let word_count = self.words.len();
        let total_bits = word_count * 11;
        let checksum_bits = word_count / 3; // CS = ENT / 32, and word_count = (ENT + CS) / 11
        let entropy_bits = total_bits - checksum_bits;
        let entropy_bytes = entropy_bits / 8;

        // Extract entropy and checksum from word indices
        let bits = bits_of_indices(indices);

        // Convert entropy bits to bytes
        let mut entropy = vec![0u8; entropy_bytes];
        pack_bits(&bits, &mut entropy);

        // Compute expected checksum
        let hash = sha256(&entropy);
        let expected_checksum_bits: Vec<bool> = bits_of_bytes(&hash).take(checksum_bits).collect();

        // Compare with actual checksum bits
        Ok(bits.get(entropy_bits..) == Some(expected_checksum_bits.as_slice()))
    }

    /// Returns the mnemonic phrase as a string.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let entropy = [0u8; 16];
    /// let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
    /// println!("{}", mnemonic.phrase());
    /// ```
    #[must_use]
    pub fn phrase(&self) -> String {
        self.words.join(self.language.separator())
    }

    /// Returns the individual words of the mnemonic.
    #[must_use]
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// Returns the language of the mnemonic.
    #[must_use]
    pub fn language(&self) -> Language {
        self.language
    }

    /// Converts the mnemonic to a 512-bit (64-byte) seed.
    ///
    /// The seed is derived using PBKDF2-HMAC-SHA512 with 2048 iterations.
    /// The salt is "mnemonic" concatenated with the optional passphrase.
    ///
    /// # Arguments
    ///
    /// * `passphrase` - An optional passphrase for additional security
    ///
    /// # Returns
    ///
    /// A 64-byte seed.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
    /// let seed = mnemonic.to_seed("TREZOR");
    /// assert_eq!(seed.len(), 64);
    /// ```
    #[must_use]
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        // Normalize the mnemonic phrase using NFKD normalization
        let mnemonic_normalized = self.phrase().nfkd_normalize();
        let passphrase_normalized = passphrase.nfkd_normalize();

        // Salt is "mnemonic" + passphrase
        let salt = format!("mnemonic{passphrase_normalized}");

        // PBKDF2-HMAC-SHA512 with 2048 iterations
        let seed_vec = pbkdf2_sha512(mnemonic_normalized.as_bytes(), salt.as_bytes(), 2048, 64);

        let mut seed = [0u8; 64];
        seed.copy_from_slice(&seed_vec);
        seed
    }

    /// Converts the mnemonic to a seed with an empty passphrase.
    ///
    /// Equivalent to `to_seed("")`.
    #[must_use]
    pub fn to_seed_normalized(&self) -> [u8; 64] {
        self.to_seed("")
    }

    /// Returns the entropy bytes that were used to generate this mnemonic.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let original_entropy = [0u8; 16];
    /// let mnemonic = Mnemonic::from_entropy(&original_entropy).unwrap();
    /// let extracted = mnemonic.entropy();
    /// assert_eq!(extracted, original_entropy);
    /// ```
    #[must_use]
    pub fn entropy(&self) -> Vec<u8> {
        self.extract_entropy_internal().0
    }

    /// Returns the entropy bytes with checksum appended.
    ///
    /// This is equivalent to Go SDK's `MnemonicToByteArray` function.
    /// The returned bytes contain the original entropy followed by the
    /// checksum bits (padded to a full byte if necessary).
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let entropy = [0u8; 16]; // 128 bits
    /// let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
    /// let with_checksum = mnemonic.entropy_with_checksum();
    /// // 128 bits entropy + 4 bits checksum = 132 bits = 17 bytes
    /// assert_eq!(with_checksum.len(), 17);
    /// ```
    #[must_use]
    pub fn entropy_with_checksum(&self) -> Vec<u8> {
        // Get word indices to extract the full bit stream
        let indices: Vec<usize> = self
            .words
            .iter()
            .map(|w| self.language.word_index(w).unwrap_or(0))
            .collect();

        let word_count = self.words.len();
        let total_bits = word_count * 11;
        let checksum_bit_count = word_count / 3;
        let entropy_bits = total_bits - checksum_bit_count;

        // Calculate full byte size needed
        let full_byte_size = (entropy_bits + checksum_bit_count).div_ceil(8);

        // Extract all bits from word indices
        let bits = bits_of_indices(&indices);

        // Convert to bytes
        let mut result = vec![0u8; full_byte_size];
        pack_bits(&bits, &mut result);

        result
    }

    /// Internal method to extract entropy from words.
    /// Returns (`entropy_bytes`, `checksum_bit_count`).
    fn extract_entropy_internal(&self) -> (Vec<u8>, usize) {
        let word_count = self.words.len();
        let total_bits = word_count * 11;
        let checksum_bits = word_count / 3;
        let entropy_bits = total_bits - checksum_bits;
        let entropy_bytes = entropy_bits / 8;

        // Get word indices
        let indices: Vec<usize> = self
            .words
            .iter()
            .map(|w| self.language.word_index(w).unwrap_or(0))
            .collect();

        // Extract bits from word indices
        let bits = bits_of_indices(&indices);

        // Convert to bytes (excluding checksum)
        let mut entropy = vec![0u8; entropy_bytes];
        pack_bits(&bits, &mut entropy);

        (entropy, checksum_bits)
    }

    /// Validates the mnemonic checksum.
    ///
    /// Returns `true` if the mnemonic has a valid checksum.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let indices: Vec<usize> = self
            .words
            .iter()
            .filter_map(|w| self.language.word_index(w))
            .collect();

        if indices.len() != self.words.len() {
            return false;
        }

        self.validate_checksum(&indices).unwrap_or(false)
    }

    /// Serialize mnemonic to binary format (UTF-8 encoded phrase).
    ///
    /// This returns the mnemonic phrase as UTF-8 bytes, which can be used
    /// for storage or transmission.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let entropy = [0u8; 16];
    /// let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
    /// let binary = mnemonic.to_binary();
    /// let restored = Mnemonic::from_binary(&binary).unwrap();
    /// assert_eq!(mnemonic.phrase(), restored.phrase());
    /// ```
    #[must_use]
    pub fn to_binary(&self) -> Vec<u8> {
        self.phrase().into_bytes()
    }

    /// Deserialize mnemonic from binary format (UTF-8 encoded phrase).
    ///
    /// This parses a mnemonic from UTF-8 bytes that were produced by `to_binary()`.
    ///
    /// # Arguments
    ///
    /// * `data` - The UTF-8 encoded mnemonic phrase
    ///
    /// # Returns
    ///
    /// A validated `Mnemonic` instance.
    ///
    /// # Errors
    ///
    /// Returns an error if the data is not valid UTF-8 or if the phrase is invalid.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip39::Mnemonic;
    ///
    /// let phrase = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// let mnemonic = Mnemonic::from_binary(phrase).unwrap();
    /// assert!(mnemonic.is_valid());
    /// ```
    pub fn from_binary(data: &[u8]) -> Result<Self> {
        let phrase = std::str::from_utf8(data)
            .map_err(|e| Error::InvalidMnemonic(format!("invalid UTF-8: {e}")))?;
        Self::from_phrase(phrase)
    }
}

/// Extension trait for NFKD normalization of strings.
///
/// BIP-39 requires NFKD for the mnemonic sentence and the passphrase that seed
/// PBKDF2 (`bip-0039.mediawiki:94-96` at `bitcoin/bips@100ba872`), as the
/// TypeScript SDK applies it (`String.normalize('NFKD')`, `ts-sdk@9e3ede6`
/// `src/compat/Mnemonic.ts:271-272`); the Go SDK passes the raw bytes
/// (`go-sdk@2ca481c` `compat/bip39/bip39.go:256-257`). Before #163 this was a
/// pass-through, so a phrase or passphrase not already in NFKD seeded other
/// bytes than BIP-39's.
trait NfkdNormalize {
    fn nfkd_normalize(&self) -> String;
}

impl NfkdNormalize for str {
    fn nfkd_normalize(&self) -> String {
        self.nfkd().collect()
    }
}

impl NfkdNormalize for String {
    fn nfkd_normalize(&self) -> String {
        self.as_str().nfkd_normalize()
    }
}

#[cfg(test)]
#[path = "mnemonic_tests.rs"]
mod unit_tests;
