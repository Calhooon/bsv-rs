// Rust transcriptions at the sibling@50d437b node pin.
// bitcoin-sv@6504a3af src/test/arith_uint256_tests.cpp:501-538.
pub(crate) const SET_COMPACT: [(u32, bool, bool, &str); 14] = [
    (0x0012_3456, false, false, "0"),
    (0x0112_3456, false, false, "12"),
    (0x0212_3456, false, false, "1234"),
    (0x0312_3456, false, false, "123456"),
    (0x0412_3456, false, false, "12345600"),
    (
        0x2012_3456,
        false,
        false,
        "1234560000000000000000000000000000000000000000000000000000000000",
    ),
    (
        0x2112_3456,
        false,
        true,
        "3456000000000000000000000000000000000000000000000000000000000000",
    ),
    (0x0092_3456, false, false, "0"),
    (0x0192_3456, true, false, "12"),
    (0x0292_3456, true, false, "1234"),
    (0x0392_3456, true, false, "123456"),
    (0x0492_3456, true, false, "12345600"),
    (
        0x2092_3456,
        true,
        false,
        "1234560000000000000000000000000000000000000000000000000000000000",
    ),
    (
        0x2192_3456,
        true,
        true,
        "3456000000000000000000000000000000000000000000000000000000000000",
    ),
];
// bitcoin-sv@6504a3af src/test/arith_uint256_tests.cpp:540-703.
// Includes the design probe's repeated zero regression row.
pub(crate) const GET_COMPACT: [(u32, u32, bool, bool, bool); 21] = [
    (0, 0, false, false, false),
    (0x0012_3456, 0, false, false, false),
    (0x0100_3456, 0, false, false, false),
    (0x0200_0056, 0, false, false, false),
    (0x0300_0000, 0, false, false, false),
    (0x0400_0000, 0, false, false, false),
    (0x0092_3456, 0, false, false, false),
    (0x0180_3456, 0, false, false, false),
    (0x0280_0056, 0, false, false, false),
    (0x0380_0000, 0, false, false, false),
    (0x0480_0000, 0, false, false, false),
    (0x0112_3456, 0x0112_0000, false, false, false),
    (0x01fe_dcba, 0x01fe_0000, true, true, false),
    (0x0212_3456, 0x0212_3400, false, false, false),
    (0x0312_3456, 0x0312_3456, false, false, false),
    (0x0412_3456, 0x0412_3456, false, false, false),
    (0x0492_3456, 0x0492_3456, true, true, false),
    (0x0500_9234, 0x0500_9234, false, false, false),
    (0x2012_3456, 0x2012_3456, false, false, false),
    (0xff12_3456, 0, false, false, true),
    (0, 0, false, false, false),
];
