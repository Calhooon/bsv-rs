//! The u32 integer check against the i64 check it stands on (#1328).
#![cfg(test)]

use super::*;

/// #1328: the u32 check answers as the i64 check it stands on, in the
/// same words, at every edge of a range and of the type: the value or
/// the default inside the range, below `min`, above `max`, and absent
/// with no default.
#[test]
fn the_u32_integer_check_answers_in_the_words_of_the_i64_check_1328() {
    let edges = [
        None,
        Some(0),
        Some(1),
        Some(7),
        Some(9),
        Some(u32::MAX - 1),
        Some(u32::MAX),
    ];
    for value in edges {
        for default in edges {
            for min in edges {
                for max in edges {
                    let wide = validate_integer(
                        value.map(i64::from),
                        "limit",
                        default.map(i64::from),
                        min.map(i64::from),
                        max.map(i64::from),
                    );
                    let narrow = validate_integer_u32(value, "limit", default, min, max);
                    assert_eq!(
                        narrow.map(i64::from),
                        wide,
                        "{value:?} {default:?} {min:?} {max:?}"
                    );
                }
            }
        }
    }
    assert_eq!(
        validate_integer_u32(Some(3), "limit", None, Some(7), None)
            .unwrap_err()
            .to_string(),
        "wallet error: Invalid limit: must be at least 7"
    );
    assert_eq!(
        validate_integer_u32(Some(u32::MAX), "limit", None, None, Some(9))
            .unwrap_err()
            .to_string(),
        "wallet error: Invalid limit: must be no more than 9"
    );
    assert_eq!(
        validate_integer_u32(None, "limit", None, None, None)
            .unwrap_err()
            .to_string(),
        "wallet error: Invalid limit: a valid integer is required"
    );
}
