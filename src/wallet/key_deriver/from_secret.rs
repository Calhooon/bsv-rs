//! The derivations of [`KeyDeriver`] over a shared secret already derived
//! (#92): the one place a derivation's arithmetic follows its key exchange,
//! so [`KeyDeriver`]'s own doors and a deriver that keeps a counterparty's
//! secret (`CachedKeyDeriver`) derive the same bytes.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use k256::elliptic_curve::zeroize::Zeroizing;

use crate::error::Result;
use crate::primitives::{PrivateKey, PublicKey, SymmetricKey};

use super::{Counterparty, KeyDeriver, Protocol};

impl KeyDeriver {
    /// What every derivation by protocol and key ID starts from, in its
    /// order: the counterparty normalised to its public key, the validated
    /// invoice number, and the shared secret of the root key and that
    /// counterparty, lent to `derive` where it lies and wiped when it returns.
    ///
    /// # Errors
    ///
    /// The refusals of [`compute_invoice_number`](Self::compute_invoice_number),
    /// `Error::PointAtInfinity` from the key exchange, not reached but by
    /// chance, and `derive`'s own.
    pub(super) fn with_prepared<R>(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        derive: impl FnOnce(&PublicKey, &str, &[u8; 33]) -> Result<R>,
    ) -> Result<R> {
        let counterparty_key = self.normalize_counterparty(counterparty)?;
        let invoice_number = Self::compute_invoice_number(protocol, key_id)?;
        self.with_shared_secret(&counterparty_key, |secret| {
            derive(&counterparty_key, &invoice_number, secret)
        })
    }

    /// The 33 compressed bytes of the ECDH shared secret of the root key and
    /// a normalised counterparty, the one key exchange of every derivation
    /// for that counterparty, lent to `use_secret` where they are written and
    /// wiped when it returns (#92).
    pub(super) fn with_shared_secret<R>(
        &self,
        counterparty_key: &PublicKey,
        use_secret: impl FnOnce(&[u8; 33]) -> Result<R>,
    ) -> Result<R> {
        let mut secret = Zeroizing::new([0u8; 33]);
        self.write_shared_secret(counterparty_key, &mut secret)?;
        use_secret(&secret)
    }

    /// Writes the 33 compressed bytes of the ECDH shared secret of the root
    /// key and a normalised counterparty into `out`, where its caller holds
    /// it (#92).
    pub(crate) fn write_shared_secret(
        &self,
        counterparty_key: &PublicKey,
        out: &mut [u8; 33],
    ) -> Result<()> {
        counterparty_key.write_shared_secret(&self.root_key, out)
    }

    /// [`derive_public_key`](Self::derive_public_key) over the shared secret
    /// of the root key and `counterparty_key`, already derived, and a
    /// validated invoice number.
    pub(crate) fn public_key_from_secret(
        &self,
        counterparty_key: &PublicKey,
        secret: &[u8; 33],
        invoice_number: &str,
        for_self: bool,
    ) -> Result<PublicKey> {
        if for_self {
            // Derive child from our private key
            Ok(self
                .root_key
                .derive_child_from_secret(secret, invoice_number)?
                .public_key())
        } else {
            // Derive child from counterparty's public key
            counterparty_key.derive_child_from_secret(secret, invoice_number)
        }
    }

    /// The child private key of the root key over the shared secret of the
    /// root key and a counterparty, already derived.
    pub(crate) fn private_key_from_secret(
        &self,
        secret: &[u8; 33],
        invoice_number: &str,
    ) -> Result<PrivateKey> {
        self.root_key
            .derive_child_from_secret(secret, invoice_number)
    }

    /// [`derive_symmetric_key`](Self::derive_symmetric_key) over the shared
    /// secret of the root key and `counterparty_key` (the `anyone` key for
    /// `anyone`), already derived: the x coordinate of the ECDH of the two
    /// derived keys.
    pub(crate) fn symmetric_key_from_secret(
        &self,
        counterparty_key: &PublicKey,
        secret: &[u8; 33],
        invoice_number: &str,
    ) -> Result<SymmetricKey> {
        let derived_public =
            self.public_key_from_secret(counterparty_key, secret, invoice_number, false)?;
        let derived_private = self.private_key_from_secret(secret, invoice_number)?;
        let mut shared = Zeroizing::new([0u8; 33]);
        derived_public.write_shared_secret(&derived_private, &mut shared)?;
        // Use x-coordinate as symmetric key
        SymmetricKey::from_bytes(shared.get(1..).unwrap_or_default())
    }
}
