//! Satoshis per kilobyte fee model.
//!
//! This module provides the [`SatoshisPerKilobyte`] fee model that computes
//! transaction fees based on the estimated transaction size.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::num::NonZeroU64;

use crate::transaction::fee_model::FeeModel;
use crate::transaction::transaction::Transaction;
use crate::Result;

/// The bytes of a kilobyte, the size a whole rate is stated for.
const KILOBYTE: NonZeroU64 = match NonZeroU64::new(1000) {
    Some(bytes) => bytes,
    None => NonZeroU64::MIN,
};

/// A fee rate held exactly: `satoshis` for every `bytes` bytes of size.
///
/// The one place a size-based fee is computed: [`SatoshisPerKilobyte`] is
/// the ratio of its rate to 1000 bytes, and a live policy keeps the ratio
/// its service stated, so a policy below one satoshi a kilobyte is not a
/// rate of zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rate {
    /// The satoshis asked for every `bytes` bytes.
    satoshis: u64,
    /// The bytes those satoshis are asked for; never zero.
    bytes: NonZeroU64,
}

impl Rate {
    /// `satoshis` for every `bytes` bytes.
    pub(super) const fn new(satoshis: u64, bytes: NonZeroU64) -> Self {
        Self { satoshis, bytes }
    }

    /// A whole rate, in satoshis per kilobyte.
    pub(super) const fn per_kilobyte(rate: u64) -> Self {
        Self::new(rate, KILOBYTE)
    }

    /// The least whole rate, in satoshis per kilobyte, that pays this rate
    /// at every size: the ratio rounded up. A whole rate is itself and a
    /// rate of zero is 0; no rate above zero is 0, so a ratio below one
    /// satoshi a kilobyte is 1.
    ///
    /// The ratio rounded down pays less than the ratio from some size on (3
    /// satoshis for 2000 bytes as 1 sat/kB: 10 satoshis for 10,000 bytes
    /// where the ratio asks 15), and nothing at all where it is 0.
    pub(super) fn whole(self) -> u64 {
        let per_kilobyte =
            (u128::from(self.satoshis) * 1000).div_ceil(u128::from(self.bytes.get()));
        u64::try_from(per_kilobyte).unwrap_or(u64::MAX)
    }

    /// The fee for `size` bytes, by the node's formula (`CFeeRate::GetFee`)
    /// on the exact ratio: the floor of size times satoshis over bytes, at
    /// least one satoshi where the satoshis and the size are above zero, and
    /// zero where the satoshis are zero.
    ///
    /// For a whole rate it is the floor of size times rate over 1000
    /// (conformance fee-model-mismatch.0001: 1001 bytes at 1 sat/kB is 1,
    /// not 2).
    ///
    /// # Errors
    ///
    /// A size times the rate in satoshis per kilobyte that does not fit in a
    /// `u64` is a `FeeModelError`, never a wrapped fee.
    pub(super) fn fee(self, size: usize) -> Result<u64> {
        let bytes = u128::from(self.bytes.get());
        // A usize times a u64 is below 2^128: no overflow.
        let product = size as u128 * u128::from(self.satoshis);
        // Size times the rate in satoshis per kilobyte is product * 1000 /
        // bytes; it fits in a u64 where product * 1000 is at most
        // u64::MAX * bytes, and a product * 1000 past u128 is past that too.
        let fits = product
            .checked_mul(1000)
            .is_some_and(|scaled| scaled <= u128::from(u64::MAX) * bytes);
        let fee = u64::try_from(product / bytes)
            .ok()
            .filter(|_| fits)
            .ok_or_else(|| {
                crate::Error::FeeModelError(format!(
                    "fee out of range: {size} bytes at {}",
                    self.words()
                ))
            })?;
        // The node raises a fee of zero to one satoshi for a rate above zero
        // and a size above zero alone: a rate of zero charges nothing.
        if fee == 0 && self.satoshis > 0 && size > 0 {
            return Ok(1);
        }
        Ok(fee)
    }

    /// The rate as a fee refusal words it: a whole rate as it always has, a
    /// ratio over another size in its own words.
    fn words(self) -> String {
        if self.bytes == KILOBYTE {
            format!("{} sat/kB", self.satoshis)
        } else {
            format!("{} satoshis per {} bytes", self.satoshis, self.bytes)
        }
    }

    /// The fee for `tx` at its estimated size.
    ///
    /// # Errors
    ///
    /// What [`SatoshisPerKilobyte::estimate_size`] and [`Self::fee`] refuse.
    pub(super) fn fee_of(self, tx: &Transaction) -> Result<u64> {
        self.fee(SatoshisPerKilobyte::estimate_size(tx)?)
    }
}

/// Represents the "satoshis per kilobyte" transaction fee model.
///
/// This fee model computes fees based on the transaction size in bytes,
/// charging a specified number of satoshis per kilobyte of transaction data.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{SatoshisPerKilobyte, FeeModel, Transaction};
///
/// // 100 satoshis per kilobyte (standard BSV fee rate)
/// let fee_model = SatoshisPerKilobyte::new(100);
/// let tx = Transaction::new();
/// let fee = fee_model.compute_fee(&tx)?;
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SatoshisPerKilobyte {
    /// The number of satoshis paid per kilobyte of transaction size.
    pub value: u64,
}

impl SatoshisPerKilobyte {
    /// Constructs an instance of the sat/kb fee model.
    ///
    /// # Arguments
    ///
    /// * `value` - The number of satoshis per kilobyte to charge as a fee
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use bsv_rs::transaction::SatoshisPerKilobyte;
    ///
    /// let fee_model = SatoshisPerKilobyte::new(100); // 100 sat/KB
    /// ```
    #[must_use]
    pub fn new(value: u64) -> Self {
        Self { value }
    }

    /// Estimates the transaction size in bytes.
    ///
    /// This method computes the (potentially estimated) size of the transaction
    /// by calculating the size of all inputs and outputs, including varint
    /// lengths.
    ///
    /// # Arguments
    ///
    /// * `tx` - The transaction to estimate the size of
    ///
    /// # Returns
    ///
    /// The estimated size in bytes.
    pub(super) fn estimate_size(tx: &Transaction) -> Result<usize> {
        let mut inputs = Vec::with_capacity(tx.inputs().len());
        for (i, input) in tx.inputs().iter().enumerate() {
            inputs.push(
                match (&input.unlocking_script, &input.unlocking_script_template) {
                    (Some(s), _) => s.to_binary().len(),
                    (_, Some(t)) => t.estimate_length(),
                    (None, None) => {
                        return Err(crate::Error::FeeModelError(format!(
                            "Input {i} must have an unlocking script or template for fee computation"
                        )));
                    }
                },
            );
        }
        let outputs: Vec<usize> = tx
            .outputs()
            .iter()
            .map(|o| o.locking_script.to_binary().len())
            .collect();
        // The reference's fee model sizes through `transactionSize` too (#1067).
        Ok(crate::transaction::transaction_size(&inputs, &outputs))
    }
}

impl FeeModel for SatoshisPerKilobyte {
    /// Computes the fee for a given transaction by the node's formula
    /// (`CFeeRate::GetFee`).
    ///
    /// The fee is the transaction's estimated size in bytes times the rate,
    /// divided by 1000 and rounded down. At a rate above zero it is at least
    /// one satoshi; at a rate of zero it is zero, whatever the size.
    ///
    /// The TypeScript and Go SDKs round the same quotient up where this rounds
    /// down. All three charge nothing at a rate of zero.
    ///
    /// # Arguments
    ///
    /// * `tx` - The transaction for which a fee is to be computed
    ///
    /// # Returns
    ///
    /// The fee in satoshis for the transaction.
    ///
    /// # Errors
    ///
    /// An input with neither an unlocking script nor a template, and a size
    /// times rate that does not fit in a `u64`, are each a `FeeModelError`.
    fn compute_fee(&self, tx: &Transaction) -> Result<u64> {
        Rate::per_kilobyte(self.value).fee_of(tx)
    }
}

impl Default for SatoshisPerKilobyte {
    /// Creates a default fee model with 100 sat/KB (standard BSV fee rate).
    fn default() -> Self {
        Self::new(100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new() {
        let fee_model = SatoshisPerKilobyte::new(100);
        assert_eq!(fee_model.value, 100);
    }

    #[test]
    fn test_default() {
        let fee_model = SatoshisPerKilobyte::default();
        assert_eq!(fee_model.value, 100);
    }

    #[test]
    fn test_varint_size() {
        use crate::transaction::var_uint_size;
        assert_eq!(var_uint_size(0), 1);
        assert_eq!(var_uint_size(0xFC), 1);
        assert_eq!(var_uint_size(0xFD), 3);
        assert_eq!(var_uint_size(0xFFFF), 3);
        assert_eq!(var_uint_size(0x10000), 5);
    }

    /// The expression `compute_fee` held before the ratio: the floor of size
    /// times rate over 1000, a product past `u64` refused, at least one
    /// satoshi at a rate above zero.
    fn fee_before_the_ratio(size: usize, rate: u64) -> Option<u64> {
        let fee = (size as u64).checked_mul(rate)? / 1000;
        Some(if rate > 0 { fee.max(1) } else { fee })
    }

    /// No answer of `SatoshisPerKilobyte` moves: at every size above zero and
    /// every whole rate the ratio over 1000 bytes gives the fee, or the
    /// refusal, of the expression before it. (At a size of zero, which no
    /// transaction has, the node charges nothing and so does the ratio; the
    /// expression before it charged one satoshi.)
    #[test]
    fn a_whole_rate_pays_what_it_paid_before_the_ratio() {
        let sizes = (1..=3000usize).chain([
            9_999,
            10_000,
            65_535,
            1_000_000,
            usize::MAX / 1000,
            usize::MAX / 2,
            usize::MAX - 1,
            usize::MAX,
        ]);
        let rates = (0..=1100u64).chain([
            1999,
            2000,
            100_000,
            1_000_000_000,
            2_100_000_000_000_000,
            u64::MAX / 1000,
            u64::MAX / 10,
            u64::MAX / 10 + 1,
            u64::MAX - 1,
            u64::MAX,
        ]);
        let rates: Vec<u64> = rates.collect();
        let (mut cells, mut refused) = (0u64, 0u64);
        for size in sizes {
            for &rate in &rates {
                let now = Rate::per_kilobyte(rate).fee(size);
                match fee_before_the_ratio(size, rate) {
                    Some(fee) => assert_eq!(now, Ok(fee), "{size} bytes at {rate} sat/kB"),
                    None => {
                        refused += 1;
                        assert_eq!(
                            now,
                            Err(crate::Error::FeeModelError(format!(
                                "fee out of range: {size} bytes at {rate} sat/kB"
                            ))),
                            "{size} bytes at {rate} sat/kB"
                        );
                    }
                }
                cells += 1;
            }
        }
        assert_eq!(cells, 3008 * 1111, "the cells run");
        assert!(refused > 0, "no cell past a u64 was run");
    }

    /// The boundary of the refusal on a whole rate, one product either side
    /// of `u64::MAX`, and the size of zero.
    #[test]
    fn a_whole_rate_is_refused_where_its_product_passes_a_u64() {
        // 5 * (u64::MAX / 5) is u64::MAX; one more byte passes it
        let rate = u64::MAX / 5;
        assert_eq!(Rate::per_kilobyte(rate).fee(5), Ok(u64::MAX / 1000));
        assert!(Rate::per_kilobyte(rate).fee(6).is_err());
        assert_eq!(Rate::per_kilobyte(rate).fee(0), Ok(0));
        assert_eq!(Rate::per_kilobyte(0).fee(usize::MAX), Ok(0));
    }

    /// A policy's ratio is computed in integers wide enough: a `satoshis`
    /// and a `bytes` both large give the fee of the ratio they reduce to,
    /// where their product with the size passes a `u64`.
    #[test]
    fn a_ratio_of_large_members_pays_as_the_ratio_it_reduces_to() {
        let bytes = NonZeroU64::new(1_000_000_000).unwrap();
        let large = Rate::new(1_000_000_000_000_000, bytes);
        assert_eq!(large.whole(), 1_000_000_000);
        for size in [1usize, 10, 999, 20_000, 1_000_000, 4_000_000_000] {
            assert_eq!(
                large.fee(size),
                Rate::per_kilobyte(1_000_000_000).fee(size),
                "{size} bytes"
            );
        }
        assert_eq!(large.fee(20_000), Ok(20_000_000_000));
    }

    /// The node's formula on the exact ratio, cell by cell: below, at and
    /// above the policy's bytes; a ratio of zero satoshis; a size of zero.
    #[test]
    fn a_ratio_pays_the_floor_of_size_times_satoshis_over_bytes() {
        let ratio = |satoshis, bytes| Rate::new(satoshis, NonZeroU64::new(bytes).unwrap());
        for (satoshis, bytes, cells) in [
            (1, 2000, [1, 1, 1, 1, 1, 5]),
            (1, 4000, [1, 1, 1, 1, 1, 2]),
            (3, 2000, [1, 1, 3, 3, 4, 15]),
            (5, 10_000, [1, 1, 1, 1, 1, 5]),
            (1, 1000, [1, 1, 2, 2, 3, 10]),
            (100, 1000, [25, 100, 200, 200, 300, 1000]),
            (0, 1000, [0, 0, 0, 0, 0, 0]),
            (0, 2000, [0, 0, 0, 0, 0, 0]),
        ] {
            let rate = ratio(satoshis, bytes);
            for (size, fee) in [250usize, 1000, 2000, 2001, 3000, 10_000]
                .into_iter()
                .zip(cells)
            {
                assert_eq!(rate.fee(size), Ok(fee), "{size} bytes at {rate:?}");
            }
            assert_eq!(rate.fee(0), Ok(0), "no bytes at {rate:?}");
        }
        assert_eq!(ratio(1, 2000).whole(), 1);
        assert_eq!(ratio(3, 2000).whole(), 2);
        assert_eq!(Rate::per_kilobyte(u64::MAX).whole(), u64::MAX);
        assert_eq!(
            ratio(1, 2000).fee(usize::MAX),
            Ok(u64::try_from(usize::MAX / 2000).unwrap())
        );
        assert_eq!(
            ratio(u64::MAX, 7).fee(usize::MAX),
            Err(crate::Error::FeeModelError(format!(
                "fee out of range: {} bytes at {} satoshis per 7 bytes",
                usize::MAX,
                u64::MAX
            )))
        );
    }

    /// The whole rate a ratio is handed out as is the least whole rate that
    /// pays the ratio at every size: the ratio rounded up. A ratio that is a
    /// whole number of satoshis a kilobyte is that number, the one it was
    /// handed out as, and pays the same fee at every size; any other is the
    /// next whole rate up, which never pays less, and the whole rate below
    /// it, the one handed out until now, pays less at a thousand times the
    /// ratio's bytes. A ratio above zero is never handed out as 0.
    #[test]
    fn the_whole_rate_is_the_least_that_pays_the_ratio_at_every_size() {
        let (mut whole_rates, mut rounded_up) = (0u32, 0u32);
        for satoshis in [0u64, 1, 2, 3, 7, 999, 1000, 1001, 123_456] {
            for bytes in [
                1u64, 3, 7, 999, 1000, 1001, 2000, 4000, 10_000, 100_000, 1_000_000,
            ] {
                let rate = Rate::new(satoshis, NonZeroU64::new(bytes).unwrap());
                let whole = rate.whole();
                let own = Rate::per_kilobyte(whole);
                let rounded_down = satoshis * 1000 / bytes;
                assert_eq!(whole == 0, satoshis == 0, "{rate:?}");
                let telling = usize::try_from(1000 * bytes).unwrap();
                let around = [bytes - 1, bytes, bytes + 1].map(|n| usize::try_from(n).unwrap());
                let sizes = [
                    1usize, 10, 250, 999, 1000, 1001, 1999, 2000, 2001, 3999, 4000,
                ]
                .into_iter()
                .chain([10_000, 65_535, 1_000_000, telling])
                .chain(around);
                if satoshis * 1000 % bytes == 0 {
                    whole_rates += 1;
                    assert_eq!(whole, rounded_down, "{rate:?}");
                    for size in sizes {
                        assert_eq!(own.fee(size), rate.fee(size), "{size} bytes at {rate:?}");
                    }
                    continue;
                }
                rounded_up += 1;
                assert_eq!(whole, rounded_down + 1, "{rate:?}");
                for size in sizes {
                    assert!(
                        own.fee(size).unwrap() >= rate.fee(size).unwrap(),
                        "{size} bytes at {rate:?}"
                    );
                }
                assert!(
                    Rate::per_kilobyte(rounded_down).fee(telling).unwrap()
                        < rate.fee(telling).unwrap(),
                    "{telling} bytes at {rate:?}"
                );
            }
        }
        assert_eq!(
            (whole_rates, rounded_up),
            (42, 57),
            "the census of the grid"
        );
        // the ends: a whole rate at the top of a u64 is itself, the smallest
        // policy there is reads as 1, and a ratio past a u64 saturates
        assert_eq!(Rate::per_kilobyte(u64::MAX).whole(), u64::MAX);
        let smallest = Rate::new(1, NonZeroU64::new(1_000_000_000).unwrap());
        assert_eq!(smallest.whole(), 1);
        assert_eq!(
            Rate::new(u64::MAX, NonZeroU64::new(7).unwrap()).whole(),
            u64::MAX
        );
    }

    #[test]
    fn test_empty_transaction_fee() {
        let fee_model = SatoshisPerKilobyte::new(1000); // 1 sat/byte
        let tx = Transaction::new();
        // Empty transaction: 4 (version) + 1 (input count) + 1 (output count) + 4 (locktime) = 10 bytes
        // 10 bytes * 1000 sat/KB / 1000 = 10 sats, exactly
        let fee = fee_model.compute_fee(&tx).unwrap();
        assert_eq!(fee, 10);
    }
}
