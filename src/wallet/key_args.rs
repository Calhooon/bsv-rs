//! The arguments and results of the seven key-related calls (getPublicKey,
//! encrypt, decrypt, createHmac, verifyHmac, createSignature, verifySignature),
//! moved out of `proto_wallet.rs`.
//!
//! Each args type carries the reference's `privileged`, `privilegedReason`
//! and `seekPermission` (`WalletEncryptionArgs`, `Wallet.interfaces.ts:663-672`
//! at `ts-stack@edf6e03`; BRC-100 `wallet/0100.md`), an absent field the
//! reference's default: not privileged, no reason, permission sought (#193).
//! A literal takes the three fields or `..Default::default()`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::types::{Counterparty, Protocol, SecurityLevel};

/// The three permission fields every key-related args type ends with, and its
/// `Default`: the protocol the reference writes for a getPublicKey that names
/// none (`[SecurityLevels.Silent, 'default']`, `WalletWireTransceiver.ts:761`),
/// an empty key ID, every option absent.
///
/// A field holding the caller's cryptographic content is marked `redact bytes`
/// (a `Vec<u8>`) or `redact opt` (an `Option<Vec<u8>>`) before its `pub`, so
/// the hand-written `Debug` prints its length (`<N bytes>`) and never the
/// bytes; an unmarked field prints as it is. `tests/arch_secret_debug.rs`
/// requires every `plaintext`, `ciphertext` and `data` field here to carry the
/// marker, and `tests/secret_debug.rs` pins what each type prints.
macro_rules! key_args {
    // The `Debug` value of one field: redacted when the field is marked, else
    // printed as it is (`$v` is always `&self.<field>`).
    (@debug_value redact bytes $v:expr) => {
        &$crate::util::debug_redact::Bytes($v)
    };
    (@debug_value redact opt $v:expr) => {
        &$crate::util::debug_redact::OptBytes($v)
    };
    (@debug_value $v:expr) => { $v };

    (
        $(#[$doc:meta])*
        pub struct $name:ident {
            $($(#[$fdoc:meta])* $(redact $kind:ident)? pub $field:ident: $ty:ty = $default:expr,)*
        }
    ) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name {
            $($(#[$fdoc])* pub $field: $ty,)*
            /// Whether the request is for the privileged keyring (`privileged`,
            /// absent read as false).
            pub privileged: Option<bool>,
            /// Why privileged access is asked (`privilegedReason`, 5 to 50 bytes
            /// in the reference's validator; required when `privileged`).
            pub privileged_reason: Option<String>,
            /// Whether to seek the user's permission where it is needed
            /// (`seekPermission`, absent read as true; false fails rather than
            /// asks).
            pub seek_permission: Option<bool>,
        }

        // Hand-written so a content field prints its length, never its bytes.
        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.debug_struct(::core::stringify!($name))
                    $(.field(
                        ::core::stringify!($field),
                        key_args!(@debug_value $(redact $kind)? &self.$field),
                    ))*
                    .field("privileged", &self.privileged)
                    .field("privileged_reason", &self.privileged_reason)
                    .field("seek_permission", &self.seek_permission)
                    .finish()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self {
                    $($field: $default,)*
                    privileged: None,
                    privileged_reason: None,
                    seek_permission: None,
                }
            }
        }
    };
}

pub(crate) fn default_protocol() -> Protocol {
    Protocol::new(SecurityLevel::Silent, "default")
}

key_args! {
    /// Arguments for getting a public key.
    pub struct GetPublicKeyArgs {
        /// If true, return the identity (root) public key.
        pub identity_key: bool = false,
        /// The protocol identifier (required if `identity_key` is false).
        pub protocol_id: Option<Protocol> = None,
        /// The key identifier (required if `identity_key` is false).
        pub key_id: Option<String> = None,
        /// The counterparty for derivation.
        pub counterparty: Option<Counterparty> = None,
        /// If true, derive the key for self; otherwise for counterparty.
        pub for_self: Option<bool> = None,
    }
}

/// Result of getting a public key.
#[derive(Debug, Clone)]
pub struct GetPublicKeyResult {
    /// The public key as a hex string.
    pub public_key: String,
}

key_args! {
    /// Arguments for encryption.
    pub struct EncryptArgs {
        /// The plaintext data to encrypt.
        redact bytes
        pub plaintext: Vec<u8> = Vec::new(),
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
    }
}

/// Result of encryption.
#[derive(Clone)]
pub struct EncryptResult {
    /// The encrypted ciphertext (IV + ciphertext + auth tag).
    pub ciphertext: Vec<u8>,
}

// Hand-written so the ciphertext prints its length, never its bytes.
impl std::fmt::Debug for EncryptResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptResult")
            .field(
                "ciphertext",
                &crate::util::debug_redact::Bytes(&self.ciphertext),
            )
            .finish()
    }
}

key_args! {
    /// Arguments for decryption.
    pub struct DecryptArgs {
        /// The ciphertext to decrypt (IV + ciphertext + auth tag).
        redact bytes
        pub ciphertext: Vec<u8> = Vec::new(),
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
    }
}

/// Result of decryption.
#[derive(Clone)]
pub struct DecryptResult {
    /// The decrypted plaintext.
    pub plaintext: Vec<u8>,
}

// Hand-written so the plaintext prints its length, never its bytes.
impl std::fmt::Debug for DecryptResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptResult")
            .field(
                "plaintext",
                &crate::util::debug_redact::Bytes(&self.plaintext),
            )
            .finish()
    }
}

key_args! {
    /// Arguments for creating an HMAC.
    pub struct CreateHmacArgs {
        /// The data to create HMAC for.
        redact bytes
        pub data: Vec<u8> = Vec::new(),
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
    }
}

/// Result of creating an HMAC.
#[derive(Debug, Clone)]
pub struct CreateHmacResult {
    /// The HMAC (32 bytes).
    pub hmac: [u8; 32],
}

key_args! {
    /// Arguments for verifying an HMAC.
    pub struct VerifyHmacArgs {
        /// The data that was HMACed.
        redact bytes
        pub data: Vec<u8> = Vec::new(),
        /// The HMAC to verify.
        pub hmac: [u8; 32] = [0; 32],
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
    }
}

/// Result of verifying an HMAC.
#[derive(Debug, Clone)]
pub struct VerifyHmacResult {
    /// True if the HMAC is valid.
    pub valid: bool,
}

key_args! {
    /// Arguments for creating a signature.
    pub struct CreateSignatureArgs {
        /// The data to sign (will be SHA-256 hashed if `hash_to_directly_sign` is None).
        redact opt
        pub data: Option<Vec<u8>> = None,
        /// A pre-computed hash to sign directly.
        pub hash_to_directly_sign: Option<[u8; 32]> = None,
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
    }
}

/// Result of creating a signature.
#[derive(Debug, Clone)]
pub struct CreateSignatureResult {
    /// The DER-encoded signature.
    pub signature: Vec<u8>,
}

key_args! {
    /// Arguments for verifying a signature.
    pub struct VerifySignatureArgs {
        /// The data that was signed.
        redact opt
        pub data: Option<Vec<u8>> = None,
        /// The pre-computed hash that was signed.
        pub hash_to_directly_verify: Option<[u8; 32]> = None,
        /// The DER-encoded signature to verify.
        pub signature: Vec<u8> = Vec::new(),
        /// The protocol identifier.
        pub protocol_id: Protocol = default_protocol(),
        /// The key identifier.
        pub key_id: String = String::new(),
        /// The counterparty for key derivation.
        pub counterparty: Option<Counterparty> = None,
        /// If true, verify with own derived public key; otherwise with counterparty's.
        pub for_self: Option<bool> = None,
    }
}

/// Result of verifying a signature.
#[derive(Debug, Clone)]
pub struct VerifySignatureResult {
    /// True if the signature is valid.
    pub valid: bool,
}
