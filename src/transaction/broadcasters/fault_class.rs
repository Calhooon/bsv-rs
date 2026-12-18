//! The status half of the one transport-fault classifier (#87, #98), with
//! no HTTP client in it, so a transport outside the `http` feature (the
//! WebSocket transport's upgrade) reads a status by the same rule as the
//! HTTP doors (`transport_fault.rs`, which calls it): a 429, and a 503
//! carrying `Retry-After`, is [`TransportFault::RateLimited`] with its wait;
//! a 502, 503 or 504 is [`TransportFault::MayHaveBeenReceived`]; every
//! other status is the far side's answer (`None`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::TransportFault;

// The answer's header map, the one `http` crate's: reqwest's re-export at the
// HTTP doors, tungstenite's at the WebSocket upgrade (one type when both are
// built).
#[cfg(feature = "http")]
use reqwest::header::{HeaderMap, RETRY_AFTER};
#[cfg(all(feature = "websocket", not(feature = "http")))]
use tokio_tungstenite::tungstenite::http::header::{HeaderMap, RETRY_AFTER};

/// The `Retry-After` value of an answer's headers (the one sent earliest when
/// repeated), when it is visible text: the one reader of the header, asked by
/// every door that classifies a status (`transport_fault::retry_after`, the
/// uploader's exchange, the WebSocket transport's upgrade).
pub(crate) fn retry_after_header(headers: &HeaderMap) -> Option<&str> {
    headers.get(RETRY_AFTER).and_then(|v| v.to_str().ok())
}

/// The fault a status reports, `retry_after` the answer's `Retry-After`
/// text (the one sent earliest when repeated); `None` when the status is the
/// far side's answer.
pub(crate) fn status_class(status: u16, retry_after: Option<&str>) -> Option<TransportFault> {
    match status {
        429 => Some(rate_limited(retry_after)),
        503 if retry_after.is_some() => Some(rate_limited(retry_after)),
        502..=504 => Some(TransportFault::MayHaveBeenReceived),
        _ => None,
    }
}

fn rate_limited(retry_after: Option<&str>) -> TransportFault {
    TransportFault::RateLimited {
        retry_after_ms: named_wait_ms(retry_after),
    }
}

/// The wait a `Retry-After` text names, in milliseconds from now by the
/// crate's clock (`crate::util::time`): the one reading of a 429's wait and
/// of the wait a wallet substrate's gateway answer or busy answer carries
/// (#94), as [`retry_after_ms`] reads it; `None` with no header or one
/// unreadable.
pub(crate) fn named_wait_ms(retry_after: Option<&str>) -> Option<u64> {
    let now = crate::util::time::current_time_secs();
    retry_after.and_then(|value| retry_after_ms(value, now))
}

/// Reads `Retry-After` (RFC 9110 section 10.2.3) as milliseconds from `now`
/// (seconds since the epoch): delta seconds, or an HTTP date (a date passed
/// is 0); saturating; `None` when unreadable.
pub(crate) fn retry_after_ms(value: &str, now: u64) -> Option<u64> {
    delta_seconds_ms(value).or_else(|| {
        let at = http_date_secs(value, now)?;
        Some(at.saturating_sub(now).saturating_mul(1000))
    })
}

/// Reads delta seconds (`1*DIGIT`) as milliseconds, saturating; anything
/// else is `None`.
fn delta_seconds_ms(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // A delay too long for a u64 of seconds is still a delay: saturate
    let seconds = value.parse::<u64>().unwrap_or(u64::MAX);
    Some(seconds.saturating_mul(1000))
}

/// Reads an HTTP date (RFC 9110 section 5.6.7: IMF-fixdate, and the
/// obsolete RFC 850 and asctime forms a recipient must accept) as seconds
/// since the epoch; a date before it is 0. `now` places a two-digit year.
pub(super) fn http_date_secs(value: &str, now: u64) -> Option<u64> {
    let parts: Vec<&str> = value.split_ascii_whitespace().collect();
    let (day, month, year, time) = match parts.as_slice() {
        [_, day, month, year, time, "GMT"] => (*day, *month, number(year, 4)?, *time),
        [_, date, time, "GMT"] => {
            let mut fields = date.split('-');
            let (day, month, short) = (fields.next()?, fields.next()?, fields.next()?);
            (day, month, two_digit_year(number(short, 2)?, now), *time)
        }
        [_, month, day, time, year] => (*day, *month, number(year, 4)?, *time),
        _ => return None,
    };
    let day = number(day, 2).or_else(|| number(day, 1))?;
    let month = month_number(month)?;
    let mut clock = time.split(':').map(|field| number(field, 2));
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if clock.next().is_some() || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second);
    Some(u64::try_from(seconds).unwrap_or(0))
}

/// A two-digit year more than 50 years ahead of `now` is the most recent
/// past year with those digits (RFC 9110 section 5.6.7).
pub(super) fn two_digit_year(short: u32, now: u64) -> u32 {
    let this_year = u32::try_from(1970 + now / 31_556_952).unwrap_or(9999);
    let year = this_year - this_year % 100 + short;
    if year > this_year.saturating_add(50) {
        year - 100
    } else {
        year
    }
}

fn number(text: &str, digits: usize) -> Option<u32> {
    if text.len() != digits || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn month_number(name: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let index = MONTHS.iter().position(|month| *month == name)?;
    u32::try_from(index + 1).ok()
}

/// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's
/// `days_from_civil`); `year` is at most four digits, so nothing overflows.
fn days_from_civil(year: u32, month: u32, day: u32) -> i64 {
    let (year, month, day) = (i64::from(year), i64::from(month), i64::from(day));
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
