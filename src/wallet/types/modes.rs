//! [`QueryMode`] and [`OutputInclude`].
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use serde::{Deserialize, Serialize};

// =============================================================================
// Query Mode
// =============================================================================

/// Query mode for filtering operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryMode {
    /// Match any of the specified items.
    #[default]
    Any,
    /// Match all of the specified items.
    All,
}

impl QueryMode {
    /// Returns the query mode as a string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            QueryMode::Any => "any",
            QueryMode::All => "all",
        }
    }
}

/// Reads `"any"` and `"all"` case for case, as the reference's validators
/// compare the text (`validationHelpers.ts:1623-1625,1686-1688` at
/// `ts-stack@edf6e03`) and as serde's reading of this type does; any other
/// text, another case included, is refused (#819), the refusal writing the
/// text's length in characters, never the text (#1671).
impl std::str::FromStr for QueryMode {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(QueryMode::Any),
            "all" => Ok(QueryMode::All),
            _ => Err(crate::Error::WalletError(format!(
                "Invalid query mode: expected 'any' or 'all', got a text of {} characters",
                s.chars().count()
            ))),
        }
    }
}

// =============================================================================
// Output Include Mode
// =============================================================================

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::wallet::OutputInclude;
/// Specifies what to include when listing outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OutputInclude {
    /// Include locking scripts with each output.
    #[serde(rename = "locking scripts")]
    LockingScripts,
    /// Include entire transactions as aggregated BEEF.
    #[serde(rename = "entire transactions")]
    EntireTransactions,
}
}

impl OutputInclude {
    /// Returns the include mode as a string.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            OutputInclude::LockingScripts => "locking scripts",
            OutputInclude::EntireTransactions => "entire transactions",
        }
    }
}

/// Reads `"locking scripts"` and `"entire transactions"` case for case, as
/// the reference's validator compares the text (`validationHelpers.ts:1626-1631`
/// at `ts-stack@edf6e03`) and as serde's reading of this type does; any other
/// text, another case included, is refused (#819), the refusal writing the
/// text's length in characters, never the text (#1671).
impl std::str::FromStr for OutputInclude {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "locking scripts" => Ok(OutputInclude::LockingScripts),
            "entire transactions" => Ok(OutputInclude::EntireTransactions),
            _ => Err(crate::Error::WalletError(format!(
                "Invalid output include mode: expected 'locking scripts' or 'entire transactions', got a text of {} characters",
                s.chars().count()
            ))),
        }
    }
}
