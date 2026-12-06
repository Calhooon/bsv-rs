//! The unit tests of `mnemonic.rs`: word counts, entropy and phrase round trips, the TREZOR seed, the binary form and the nine languages.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_word_count_entropy_bytes() {
        assert_eq!(WordCount::Words12.entropy_bytes(), 16);
        assert_eq!(WordCount::Words15.entropy_bytes(), 20);
        assert_eq!(WordCount::Words18.entropy_bytes(), 24);
        assert_eq!(WordCount::Words21.entropy_bytes(), 28);
        assert_eq!(WordCount::Words24.entropy_bytes(), 32);
    }

    #[test]
    fn test_word_count_word_count() {
        assert_eq!(WordCount::Words12.word_count(), 12);
        assert_eq!(WordCount::Words15.word_count(), 15);
        assert_eq!(WordCount::Words18.word_count(), 18);
        assert_eq!(WordCount::Words21.word_count(), 21);
        assert_eq!(WordCount::Words24.word_count(), 24);
    }

    #[test]
    fn test_from_entropy_all_zeros_12_words() {
        let entropy = [0u8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
        assert_eq!(
            mnemonic.phrase(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
    }

    #[test]
    fn test_from_entropy_all_ones_12_words() {
        let entropy = [0xffu8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
        assert_eq!(
            mnemonic.phrase(),
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
        );
    }

    #[test]
    fn test_from_phrase_valid() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
        assert!(mnemonic.is_valid());
        assert_eq!(mnemonic.words().len(), 12);
    }

    #[test]
    fn test_from_phrase_invalid_word() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword";
        let result = Mnemonic::from_phrase(phrase);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_phrase_invalid_checksum() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let result = Mnemonic::from_phrase(phrase);
        assert!(result.is_err());
    }

    #[test]
    fn test_entropy_roundtrip() {
        let original = hex::decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f").unwrap();
        let mnemonic = Mnemonic::from_entropy(&original).unwrap();
        let extracted = mnemonic.entropy();
        assert_eq!(original, extracted);
    }

    #[test]
    fn test_to_seed_trezor() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
        let seed = mnemonic.to_seed("TREZOR");
        assert_eq!(
            hex::encode(seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    #[test]
    fn test_new_generates_valid_mnemonic() {
        let mnemonic = Mnemonic::new(WordCount::Words12).unwrap();
        assert!(mnemonic.is_valid());
        assert_eq!(mnemonic.words().len(), 12);

        let mnemonic = Mnemonic::new(WordCount::Words24).unwrap();
        assert!(mnemonic.is_valid());
        assert_eq!(mnemonic.words().len(), 24);
    }

    #[test]
    fn test_invalid_entropy_length() {
        let result = Mnemonic::from_entropy(&[0u8; 15]); // 120 bits - invalid
        assert!(result.is_err());

        let result = Mnemonic::from_entropy(&[0u8; 33]); // 264 bits - invalid
        assert!(result.is_err());
    }

    #[test]
    fn test_to_binary_from_binary_roundtrip() {
        let entropy = [0u8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
        let binary = mnemonic.to_binary();
        let restored = Mnemonic::from_binary(&binary).unwrap();
        assert_eq!(mnemonic.phrase(), restored.phrase());
    }

    #[test]
    fn test_to_binary_format() {
        let entropy = [0u8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).unwrap();
        let binary = mnemonic.to_binary();
        // Binary should be UTF-8 encoded phrase
        let phrase = mnemonic.phrase();
        assert_eq!(binary, phrase.as_bytes());
    }

    #[test]
    fn test_from_binary_valid() {
        let phrase = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Mnemonic::from_binary(phrase).unwrap();
        assert!(mnemonic.is_valid());
        assert_eq!(mnemonic.words().len(), 12);
    }

    #[test]
    fn test_from_binary_invalid_utf8() {
        // Invalid UTF-8 sequence
        let invalid_utf8 = [0xff, 0xfe, 0xfd];
        let result = Mnemonic::from_binary(&invalid_utf8);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_binary_invalid_phrase() {
        let invalid_phrase = b"not a valid mnemonic phrase";
        let result = Mnemonic::from_binary(invalid_phrase);
        assert!(result.is_err());
    }

    #[test]
    fn test_binary_roundtrip_all_word_counts() {
        for word_count in [
            WordCount::Words12,
            WordCount::Words15,
            WordCount::Words18,
            WordCount::Words21,
            WordCount::Words24,
        ] {
            let mnemonic = Mnemonic::new(word_count).unwrap();
            let binary = mnemonic.to_binary();
            let restored = Mnemonic::from_binary(&binary).unwrap();
            assert_eq!(mnemonic.phrase(), restored.phrase());
            assert_eq!(
                mnemonic.words().len(),
                restored.words().len(),
                "Word count mismatch for {:?}",
                word_count
            );
        }
    }

    #[test]
    fn test_generate_mnemonic_each_language() {
        let languages = [
            Language::ChineseSimplified,
            Language::ChineseTraditional,
            Language::Czech,
            Language::English,
            Language::French,
            Language::Italian,
            Language::Japanese,
            Language::Korean,
            Language::Spanish,
        ];

        for lang in &languages {
            let entropy = [0u8; 16]; // 128 bits = 12 words
            let mnemonic = Mnemonic::from_entropy_with_language(&entropy, *lang).unwrap();
            assert_eq!(
                mnemonic.words().len(),
                12,
                "Expected 12 words for {:?}",
                lang
            );
            assert_eq!(mnemonic.language(), *lang);
            // Verify the phrase is non-empty
            assert!(!mnemonic.phrase().is_empty(), "Empty phrase for {:?}", lang);
        }
    }

    #[test]
    fn test_roundtrip_seed_non_english() {
        let languages = [
            Language::ChineseSimplified,
            Language::ChineseTraditional,
            Language::Czech,
            Language::French,
            Language::Italian,
            Language::Japanese,
            Language::Korean,
            Language::Spanish,
        ];

        for lang in &languages {
            let entropy = [0xABu8; 16]; // 128 bits
            let mnemonic = Mnemonic::from_entropy_with_language(&entropy, *lang).unwrap();

            // Generate seed
            let seed1 = mnemonic.to_seed("");
            assert_eq!(seed1.len(), 64, "Seed length wrong for {:?}", lang);

            // Generate seed with passphrase
            let seed2 = mnemonic.to_seed("test passphrase");
            assert_eq!(seed2.len(), 64);

            // Different passphrases should produce different seeds
            assert_ne!(
                seed1, seed2,
                "Seeds should differ with different passphrases for {:?}",
                lang
            );

            // Same mnemonic + same passphrase should produce same seed
            let seed3 = mnemonic.to_seed("");
            assert_eq!(seed1, seed3, "Seeds should be deterministic for {:?}", lang);
        }
    }

    #[test]
    fn test_japanese_mnemonic_with_ideographic_space() {
        // BIP-39 specifies that Japanese mnemonics use ideographic space (U+3000)
        // as the word separator.
        let entropy = [0u8; 16]; // 128 bits = 12 words
        let mnemonic = Mnemonic::from_entropy_with_language(&entropy, Language::Japanese).unwrap();

        let phrase = mnemonic.phrase();

        // The phrase should contain ideographic spaces (U+3000), not regular spaces
        assert!(
            phrase.contains('\u{3000}'),
            "Japanese mnemonic should use ideographic space separator"
        );
        assert!(
            !phrase.contains(' '),
            "Japanese mnemonic should not contain regular spaces"
        );

        // Verify word count by splitting on ideographic space
        let words: Vec<&str> = phrase.split('\u{3000}').collect();
        assert_eq!(words.len(), 12);

        // Each word should be a valid Japanese BIP-39 word
        let wordlist = &wordlists::JAPANESE;
        for word in &words {
            assert!(
                wordlist.contains(word),
                "Word '{}' not found in Japanese wordlist",
                word
            );
        }
    }

    #[test]
    fn test_language_word_count() {
        // Verify each wordlist has exactly 2048 words
        assert_eq!(wordlists::CHINESE_SIMPLIFIED.len(), 2048);
        assert_eq!(wordlists::CHINESE_TRADITIONAL.len(), 2048);
        assert_eq!(wordlists::CZECH.len(), 2048);
        assert_eq!(wordlists::ENGLISH.len(), 2048);
        assert_eq!(wordlists::FRENCH.len(), 2048);
        assert_eq!(wordlists::ITALIAN.len(), 2048);
        assert_eq!(wordlists::JAPANESE.len(), 2048);
        assert_eq!(wordlists::KOREAN.len(), 2048);
        assert_eq!(wordlists::SPANISH.len(), 2048);
    }

    #[test]
    fn test_language_default_is_english() {
        let default_lang = Language::default();
        assert_eq!(default_lang, Language::English);
    }

    #[test]
    fn test_non_english_from_phrase_roundtrip() {
        // Test that from_phrase_with_language can parse back what from_entropy generates
        let languages = [
            Language::ChineseSimplified,
            Language::ChineseTraditional,
            Language::Czech,
            Language::French,
            Language::Italian,
            Language::Japanese,
            Language::Korean,
            Language::Spanish,
        ];

        for lang in &languages {
            let entropy = [0x42u8; 16];
            let mnemonic = Mnemonic::from_entropy_with_language(&entropy, *lang).unwrap();
            let phrase = mnemonic.phrase();

            // Parse the phrase back
            let restored = Mnemonic::from_phrase_with_language(&phrase, *lang).unwrap();
            assert_eq!(
                mnemonic.entropy(),
                restored.entropy(),
                "Entropy mismatch for {:?}",
                lang
            );
        }
    }
}
