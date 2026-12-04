//! `fuzz_totp_validate`'s seeds (#1168): the target's layout (byte 0 the digit
//! count, bytes 1-4 the period, bytes 5-12 the timestamp, byte 13 the skew,
//! byte 14 the algorithm, byte 15 the secret's length, then the secret and the
//! passcode) at each range's edges, RFC 6238's SHA-1 vector, the code this
//! crate's writer gives under each other algorithm, a padded passcode and the
//! top of the counter.
use super::Corpus;
use bsv_rs::totp::{Algorithm, Totp, TotpOptions};
use std::path::Path;

const SECRET: &[u8] = b"12345678901234567890";

fn seed(
    digits: u8,
    period: u32,
    timestamp: u64,
    skew: u8,
    algorithm: u8,
    passcode: &str,
) -> Vec<u8> {
    let mut out = vec![digits];
    out.extend_from_slice(&period.to_le_bytes());
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(&[skew, algorithm, SECRET.len() as u8]);
    out.extend_from_slice(SECRET);
    out.extend_from_slice(passcode.as_bytes());
    out
}

pub(crate) fn totp_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_totp_validate");
    seeds.add("default", &seed(6, 30, 59, 1, 0, "287082"));
    seeds.add("rfc6238-sha1", &seed(8, 30, 59, 1, 0, "94287082"));
    for (label, byte, algorithm) in [
        ("sha256", 1, Algorithm::Sha256),
        ("sha512", 2, Algorithm::Sha512),
    ] {
        let options = TotpOptions::default()
            .with_digits(8)
            .with_timestamp(Some(59))
            .with_algorithm(algorithm);
        let code = Totp::generate(SECRET, Some(options)).unwrap();
        seeds.add(label, &seed(8, 30, 59, 1, byte, &code));
    }
    seeds.add("ten-digits", &seed(10, 30, 59, 0, 0, "1094287082"));
    seeds.add("padded-passcode", &seed(6, 30, 59, 1, 0, " 287082\n"));
    seeds.add("digits-0", &seed(0, 30, 59, 1, 0, ""));
    seeds.add("digits-1", &seed(1, 30, 59, 1, 0, "2"));
    seeds.add("digits-11", &seed(11, 30, 59, 1, 0, "00000000000"));
    seeds.add("period-0", &seed(6, 0, 59, 1, 0, "000000"));
    seeds.add("period-1", &seed(6, 1, 59, 1, 0, "000000"));
    seeds.add("period-86400", &seed(6, 86_400, 59, 1, 0, "000000"));
    seeds.add("period-86401", &seed(6, 86_401, 59, 1, 0, "000000"));
    seeds.add("skew-0", &seed(6, 30, 59, 0, 0, "000000"));
    seeds.add("skew-100", &seed(6, 30, 59, 100, 0, "000000"));
    seeds.add("skew-101", &seed(6, 30, 59, 101, 0, "000000"));
    seeds.add("skew-and-digits", &seed(11, 0, 59, 101, 0, "000000"));
    seeds.add("counter-top", &seed(6, 1, u64::MAX, 100, 0, "000000"));
    seeds.report("fuzz_totp_validate");
}
