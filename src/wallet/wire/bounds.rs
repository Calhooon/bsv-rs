//! Bounds at the reference's reads, before allocating or parsing entries (#473).
//! `ts-stack@edf6e03`: WalletWireTransceiver.ts:1955-1969 and
//! WalletWireProcessor.ts:109-126. Generic string-array/map codecs stay uncapped.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{integer_refusal, refused, WireReader};
use crate::primitives::{bounded_capacity_for_map, SeededIndexMap, SeededState};
use crate::wallet::{ListActionsResult, ListOutputsResult};
use crate::Error;

impl WireReader<'_> {
    pub(super) fn read_height_result(&mut self) -> Result<u64, Error> {
        // Transceiver:1882-1888: unsigned strict read, trailing data, then range.
        let height = self.read_var_int_num_strict_u64()?;
        if !self.is_empty() {
            return Err(refused(
                "Wallet Wire getHeight response contains trailing data",
            ));
        }
        if !(1..=u64::from(u32::MAX)).contains(&height) {
            return Err(refused("Wallet returned an invalid height"));
        }
        Ok(height)
    }

    pub(super) fn read_satoshis(&mut self, field: &str) -> Result<u64, Error> {
        const MAXIMUM: u64 = 2_100_000_000_000_000;
        // Transceiver:480-485,523-528,670-675. Result validation repeats
        // 0..=21e14 at WalletResultValidation.ts:2010,2053,2105.
        let value = self.read_var_int_num_strict_u64()?;
        if value > MAXIMUM {
            return Err(refused(integer_refusal(field, value, 0, MAXIMUM)));
        }
        Ok(value)
    }

    pub(super) fn read_response_count(
        &mut self,
        name: &str,
        maximum: u64,
        minimum_bytes: u64,
    ) -> Result<u64, Error> {
        let count = self.read_optional_count()?;
        if count == u64::MAX {
            return Ok(count);
        }
        if count > maximum {
            return Err(refused(format!(
                "Wallet Wire {name} exceeds the maximum collection size of {maximum}"
            )));
        }
        if count > self.remaining() as u64 / minimum_bytes {
            return Err(refused(format!(
                "Wallet Wire {name} count exceeds the remaining response data"
            )));
        }
        Ok(count)
    }

    pub(super) fn read_request_count(&mut self, name: &str) -> Result<u64, Error> {
        let count = self.read_var_int_num_strict_u64()?;
        if count > 100_000 {
            return Err(refused(format!(
                "Invalid {name} length: expected 0 through 100000, received {count}"
            )));
        }
        if count > self.remaining() as u64 {
            return Err(refused(format!(
                "Invalid {name} length: exceeds the remaining Wallet Wire frame"
            )));
        }
        Ok(count)
    }

    pub(super) fn read_response_strings(&mut self, name: &str) -> Result<Vec<String>, Error> {
        let count = self.read_response_count(name, 100_000, 1)?;
        self.read_bounded_strings(count)
    }

    /// An optional list of a result: -1 absent, else the count and its
    /// entries, an empty list kept apart from an absent one, as the reference
    /// keeps it (Transceiver:428-435,681-698; #1002).
    pub(super) fn read_optional_response_strings(
        &mut self,
        name: &str,
    ) -> Result<Option<Vec<String>>, Error> {
        let count = self.read_response_count(name, 100_000, 1)?;
        if count == u64::MAX {
            return Ok(None);
        }
        self.read_bounded_strings(count).map(Some)
    }

    pub(super) fn read_insertion_tags(&mut self) -> Result<Vec<String>, Error> {
        // Processor:1121-1132: optional, unlike signAction's required spends.
        let count = self.read_optional_count()?;
        if count == u64::MAX {
            return Ok(Vec::new());
        }
        if count > 100_000 {
            return Err(refused(format!(
                "Invalid internalizeAction output tags length: expected 0 through 100000, received {count}"
            )));
        }
        if count > self.remaining() as u64 {
            return Err(refused(
                "Invalid internalizeAction output tags length: exceeds the remaining Wallet Wire frame",
            ));
        }
        self.read_bounded_strings(count)
    }

    /// A record map (`Record`) reserving room for `count` entries, each at
    /// least three wire bytes (a key behind its length and a value behind its
    /// own), bounded by the bytes left so a declared count never reserves room
    /// past what those bytes can hold. The shared reservation of the discovery
    /// wire-record and certificate-field readers.
    pub(super) fn reserved_record_map(&self, count: usize) -> super::Record {
        SeededIndexMap::with_capacity_and_hasher(
            bounded_capacity_for_map::<String, String>(count, self.remaining(), 3),
            SeededState::default(),
        )
    }

    fn read_bounded_strings(&mut self, count: u64) -> Result<Vec<String>, Error> {
        if count == u64::MAX {
            return Ok(Vec::new());
        }
        // One entry is a length-prefixed string of one byte at least, so the
        // list grows from the entries read rather than reserving room for the
        // declared count, the shared growth `read_string_array` also uses.
        self.read_strings(count)
    }

    pub(super) fn read_actions_page(
        &mut self,
        limit: Option<u32>,
    ) -> Result<ListActionsResult, Error> {
        let total_actions = self.read_var_int_u32("listActions totalActions")?;
        let mut actions = Vec::new();
        while !self.is_empty() {
            super::require_page_capacity(actions.len(), limit, "listActions")?;
            actions.push(self.read_wallet_action()?);
        }
        super::assert_page_count(actions.len(), total_actions.into(), "listActions")?;
        Ok(ListActionsResult {
            total_actions,
            actions,
        })
    }

    pub(super) fn read_outputs_page(
        &mut self,
        limit: Option<u32>,
        balance: bool,
    ) -> Result<ListOutputsResult, Error> {
        // A BRC-112 balance is not an output count: the whole canonical
        // varint, to `2^64 - 1` (`readVarIntBnStrict`,
        // `WalletWireTransceiver.ts:725-733` at `ts-stack@11faa7d16`); a
        // count keeps its `2^32 - 1` bound (#843).
        let total_outputs = if balance {
            self.read_var_int()?
        } else {
            self.read_var_int_u32("listOutputs totalOutputs")?.into()
        };
        let beef = self.read_optional_bytes()?;
        let mut outputs = Vec::new();
        while !self.is_empty() {
            super::require_page_capacity(outputs.len(), limit, "listOutputs")?;
            outputs.push(self.read_wallet_output()?);
        }
        super::assert_page_count(outputs.len(), total_outputs, "listOutputs")?;
        Ok(ListOutputsResult {
            total_outputs,
            beef,
            outputs,
        })
    }
}
