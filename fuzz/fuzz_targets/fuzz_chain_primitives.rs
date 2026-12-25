#![no_main]
use bsv_rs::block::{
    block_subsidy, check_header_in_context, median_time_past, merkle_root, next_work_required,
    BlockHeader, ChainParams, ChainWork, CompactTarget, HeaderContextRefusal, HeaderLink,
};
use bsv_rs::primitives::{
    from_var_int, to_var_int, to_var_int_base128, var_int_base128_len, Reader, U256,
};
use libfuzzer_sys::fuzz_target;

/// A header in its context, and the subsidy at its height (#1845), from an input of
/// `header[80] network[1] prev_height[4] adjusted_time[8] interval[4]` and then `time[4] bits[4]`
/// for each header from the parent down. An answer is held to the functions it is made of.
fn header_in_context(data: &[u8]) -> Option<()> {
    let mut reader = Reader::new(data);
    let header = BlockHeader::from_reader(&mut reader).ok()?;
    let params = match reader.read_u8().ok()? % 4 {
        0 => ChainParams::main(),
        1 => ChainParams::test(),
        2 => ChainParams::regtest(),
        _ => ChainParams::main().with_no_retargeting(true),
    };
    let prev_height = reader.read_u32_le().ok()?;
    let clock = i64::from_le_bytes(reader.read_bytes(8).ok()?.try_into().ok()?);
    let params = params.with_subsidy_halving_interval(reader.read_u32_le().ok()?);
    let subsidy = block_subsidy(prev_height, &params);
    assert!(subsidy <= 5_000_000_000);
    assert!(block_subsidy(prev_height.saturating_add(1), &params) <= subsidy);

    let mut chain: Vec<HeaderLink> = (0..=prev_height)
        .rev()
        .zip(reader.read_bytes(reader.remaining()).ok()?.chunks_exact(8))
        .map(|(height, link)| HeaderLink {
            height,
            time: u32::from_le_bytes(link[..4].try_into().unwrap()),
            bits: u32::from_le_bytes(link[4..].try_into().unwrap()),
        })
        .collect();
    chain.reverse();
    let bits = next_work_required(&params, &chain[..], prev_height, header.time);
    let median = median_time_past(&chain[..], prev_height);
    let time = i64::from(header.time);
    match check_header_in_context(&header, &params, &chain[..], prev_height, clock) {
        Ok(()) => {
            assert_eq!(bits, Ok(header.bits));
            assert!(time > median.unwrap() && i128::from(time) <= i128::from(clock) + 7_200);
        }
        Err(HeaderContextRefusal::BadDiffBits { required }) => {
            assert_eq!(bits, Ok(required));
            assert_ne!(header.bits, required);
        }
        Err(HeaderContextRefusal::TimeTooOld { .. }) => assert!(time <= median.unwrap()),
        Err(HeaderContextRefusal::TimeTooNew { .. }) => {
            assert!(i128::from(time) > i128::from(clock) + 7_200);
        }
        Err(HeaderContextRefusal::BadVersion { version }) => {
            assert_eq!(version, header.version);
            assert!(version < 4);
        }
        Err(undecided) => {
            assert!(undecided.is_undecided());
            assert!(bits.is_err() || median.is_err());
        }
    }
    Some(())
}

fuzz_target!(|data: &[u8]| {
    let _ = header_in_context(data);
    if let Ok(header) = BlockHeader::from_binary(data) {
        assert_eq!(header.to_binary().as_slice(), data);
        assert_eq!(BlockHeader::from_hex(&header.to_hex()).unwrap(), header);
        let _ = header.hash();
        let _ = header.work();
    }
    let _ = BlockHeader::from_reader(&mut Reader::new(data));
    let _ = Reader::new(data).read_compact_size();
    let _ = Reader::new(data).read_var_int_lenient();
    if let Ok((value, used)) = from_var_int(data) {
        assert_eq!(to_var_int(value), data[..used]);
    }
    let mut base128 = Reader::new(data);
    let number = base128.read_var_int_base128();
    let used = base128.position();
    assert!(used <= 10);
    if let Ok(value) = number {
        assert_eq!(to_var_int_base128(value), data[..used]);
        assert_eq!(var_int_base128_len(value), used);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(work) = ChainWork::from_hex(text) {
            assert_eq!(ChainWork::from_hex(&work.to_hex()).unwrap(), work);
        }
        let _ = BlockHeader::from_hex(text);
    }
    if let Some(word) = data.get(..4) {
        let bits = u32::from_le_bytes(word.try_into().unwrap());
        let target = CompactTarget::from_bits(bits);
        let work = ChainWork::from_bits(bits);
        if !target.is_valid() {
            assert_eq!(work, ChainWork::ZERO);
        }
        let encoded = target.target.to_compact_signed(target.negative);
        let canonical = CompactTarget::from_bits(encoded);
        assert_eq!(
            canonical.target.to_compact_signed(canonical.negative),
            encoded
        );
    }
    if let Some(word) = data.get(..32) {
        let value = U256::from_le_bytes(word.try_into().unwrap());
        assert_eq!(value.checked_div(U256::ONE), Some(value));
        assert_eq!(value.wrapping_add(value.wrapping_neg()), U256::ZERO);
    }
    let leaves: Vec<[u8; 32]> = data
        .chunks_exact(32)
        .map(|s| s.try_into().unwrap())
        .collect();
    let _ = merkle_root(&leaves);
});
