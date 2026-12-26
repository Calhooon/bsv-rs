//! The readers of an outpoint's text answer what they answered while they
//! collected its parts, on generated texts (#1874): until then each collected
//! `split('.')` before it tested the part count. Those bodies are kept here,
//! as they stood, as the oracle of the ones that split once.
#![cfg(test)]

use super::types::Outpoint;
use super::validation::{parse_wallet_outpoint, validate_hex_string};
use crate::error::{Error, Result};
use crate::transaction::Txid;

/// `Outpoint::from_string` as it stood.
fn old_from_string(s: &str) -> Result<Outpoint> {
    let parts: Vec<&str> = s.split('.').collect();
    let [txid_hex, vout] = parts[..] else {
        return Err(Error::WalletError(format!(
            "Invalid outpoint format: expected 'txid.vout', got an outpoint text of {} characters",
            s.chars().count()
        )));
    };

    if txid_hex.len() != 64 {
        return Err(Error::WalletError(format!(
            "Invalid txid length: expected 64 hex chars, got {}",
            txid_hex.len()
        )));
    }

    crate::primitives::from_hex(txid_hex)?;
    let txid = Txid::from_hex(txid_hex)?;

    let vout: u32 = vout.parse().map_err(|_| {
        Error::WalletError(format!(
            "Invalid vout: a vout text of {} characters",
            vout.chars().count()
        ))
    })?;

    Ok(Outpoint { txid, vout })
}

/// `parse_wallet_outpoint` as it stood.
fn old_parse_wallet_outpoint(outpoint: &str) -> Result<Outpoint> {
    let parts: Vec<&str> = outpoint.split('.').collect();
    let [txid, vout] = parts[..] else {
        return Err(Error::WalletError(format!(
            "Invalid outpoint: expected format 'txid.vout', got an outpoint text of {} characters",
            outpoint.chars().count()
        )));
    };

    let txid = validate_hex_string(txid, "outpoint txid", Some(64), Some(64))?;
    let vout: u32 = vout.parse().map_err(|_| {
        Error::WalletError(format!(
            "Invalid outpoint vout: a vout text of {} characters is not a valid integer",
            vout.chars().count()
        ))
    })?;

    let txid =
        Txid::from_hex(&txid).map_err(|_| Error::WalletError("Invalid txid hex".to_string()))?;

    Ok(Outpoint::new(txid, vout))
}

/// A sequence of numbers that is the same on every run.
struct Draws(u64);

impl Draws {
    fn number_below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }

    fn below(&mut self, bound: usize) -> usize {
        self.number_below(bound as u64) as usize
    }

    fn one_of<'a>(&mut self, texts: &[&'a str]) -> &'a str {
        texts[self.below(texts.len())]
    }
}

/// A txid's text: 64 digits half the time, else 63, 65 or few; lower, upper or
/// mixed case; one digit in four texts made no digit, some of them of two or
/// more bytes.
fn txid_text(draws: &mut Draws) -> String {
    let digits = match draws.below(8) {
        0 => 63,
        1 => 65,
        2 => draws.below(5),
        3 => 62,
        _ => 64,
    };
    let alphabet = draws.one_of(&[
        "0123456789abcdef",
        "0123456789ABCDEF",
        "01234567abcdefABCDEF",
    ]);
    let mut text: String = (0..digits)
        .map(|_| char::from(alphabet.as_bytes()[draws.below(alphabet.len())]))
        .collect();
    if digits > 0 && draws.below(4) == 0 {
        let at = draws.below(digits);
        // Of two bytes in place of two digits, the text keeps its 64 bytes.
        let (put, taken) = [("g", 1), (" ", 1), ("é", 2), ("é", 1), ("字", 1)][draws.below(5)];
        text.replace_range(at..(at + taken).min(digits), put);
    }
    text
}

/// An index's text: a decimal number from 0 to one past the largest `u32`, or
/// one of the texts beside it.
fn vout_text(draws: &mut Draws) -> String {
    if draws.below(2) == 0 {
        return draws.number_below((1 << 32) + 1).to_string();
    }
    draws
        .one_of(&[
            "0",
            "4294967295",
            "4294967296",
            "99999999999999999999999",
            "",
            "+1",
            "-1",
            "+",
            "007",
            "0x1",
            "1e3",
            "one",
            "1 ",
            " 1",
            "é",
            "１",
            "字字",
        ])
        .to_string()
}

/// A generated text: a txid and an index joined by one dot half the time, else
/// joined by none, a part more or many, or dots alone; one in eight with a
/// space, a tab or a character of three bytes at an end.
fn generated(draws: &mut Draws) -> String {
    let (txid, vout) = (txid_text(draws), vout_text(draws));
    let mut text = match draws.below(16) {
        0 => txid,
        1 => vout,
        2 => format!("{txid}.{vout}.{}", vout_text(draws)),
        3 => format!("{txid}.{vout}."),
        4 => format!(".{txid}.{vout}"),
        5 => format!("{txid}..{vout}"),
        6 => {
            let parts = 3 + draws.below(40);
            (0..parts)
                .map(|_| vout_text(draws))
                .collect::<Vec<_>>()
                .join(".")
        }
        7 => ".".repeat(draws.below(40)),
        _ => format!("{txid}.{vout}"),
    };
    if draws.below(8) == 0 {
        let end = draws.one_of(&[" ", "\t", "字"]);
        if draws.below(2) == 0 {
            text.insert_str(0, end);
        } else {
            text.push_str(end);
        }
    }
    text
}

/// What the readings of one reader differed in, and what they answered.
#[derive(Debug, Default)]
struct Tally {
    verdicts: usize,
    values: usize,
    error_texts: usize,
    read: usize,
    refused_by_count: usize,
    refused_later: usize,
}

impl Tally {
    fn compare(&mut self, old: &Result<Outpoint>, new: std::result::Result<Outpoint, String>) {
        match (old, new) {
            (Ok(old), Ok(new)) => {
                self.read += 1;
                self.values += usize::from(*old != new);
            }
            (Err(old), Err(new)) => {
                let old = old.to_string();
                if old.contains("expected 'txid.vout'") || old.contains("format 'txid.vout'") {
                    self.refused_by_count += 1;
                } else {
                    self.refused_later += 1;
                }
                self.error_texts += usize::from(old != new);
            }
            _ => self.verdicts += 1,
        }
    }

    /// No difference, and every kind of answer met often enough to say so.
    fn judge(&self, reader: &str) {
        eprintln!("{reader}: {self:?}");
        assert_eq!(
            (self.verdicts, self.values, self.error_texts),
            (0, 0, 0),
            "{reader}: verdicts, values and error texts that differ"
        );
        assert!(
            self.read > 20_000 && self.refused_by_count > 20_000 && self.refused_later > 20_000,
            "{reader}: a kind of answer is hardly met: {self:?}"
        );
    }
}

/// #1874: over 250,000 generated texts the two public readers give the
/// verdict, the value and the whole error text of the bodies that collected
/// the parts.
#[test]
fn outpoint_text_readers_answer_as_the_collecting_ones_did_1874() {
    let mut draws = Draws(0x1874_1874_1874_1874);
    let [mut from_string, mut parsed] = [(); 2].map(|()| Tally::default());
    for _ in 0..250_000 {
        let text = generated(&mut draws);
        from_string.compare(
            &old_from_string(&text),
            Outpoint::from_string(&text).map_err(|e| e.to_string()),
        );
        parsed.compare(
            &old_parse_wallet_outpoint(&text),
            parse_wallet_outpoint(&text).map_err(|e| e.to_string()),
        );
    }
    from_string.judge("Outpoint::from_string");
    parsed.judge("parse_wallet_outpoint");
}

/// #1874: the serde text form is one call of `Outpoint::from_string`: a text of
/// each kind of answer reads through it as that reader's old body read it.
#[test]
fn the_outpoint_serde_text_form_answers_as_from_string_did_1874() {
    let txid = "0a".repeat(32);
    for text in [
        format!("{txid}.7"),
        format!("{}.4294967295", txid.to_uppercase()),
        txid.clone(),
        format!("{txid}.7."),
        "0a.7".to_string(),
        format!("{}.7", "0g".repeat(32)),
        format!("{txid}.4294967296"),
    ] {
        let read = serde_json::from_value::<Outpoint>(text.as_str().into());
        assert_eq!(
            read.map_err(|e| e.to_string()),
            old_from_string(&text).map_err(|e| e.to_string()),
            "{text}"
        );
    }
}
