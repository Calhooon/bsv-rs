// Record #1079: the reference's default `Spend` (no verifyFlags) on the
// splice operand and OP_SPLIT position cells of
// tests/script_splice_bounds_1079.rs, at the pin (edf6e03) and at the head
// (57c5f130, where `#readSpliceOperand` refuses an operand past nine bytes and
// a sign-magnitude value outside int64, and OP_SPLIT names INT32_MAX in its
// refusal). Build each unmodified reference in scratch space, then run:
//   git -C ~/bsv/ts-stack archive edf6e03 packages/sdk | tar -x -C "$P"
//   (cd "$P/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk_pin.mjs")
//   git -C ~/bsv/ts-stack archive 57c5f13055b555b83c1ef368fff3650abd21b6ef packages/sdk | tar -x -C "$H"
//   (cd "$H/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk_head.mjs")
//   ~/.nvm/versions/node/v22.18.0/bin/node tests/support/script_splice_bounds_1079.mjs \
//     "$W/sdk_pin.mjs" "$W/sdk_head.mjs" > tests/vectors/script_splice_bounds_1079.json
import { pathToFileURL } from 'node:url'

const pin = await import(pathToFileURL(process.argv[2]).href)
const head = await import(pathToFileURL(process.argv[3]).href)

const DATA = 'aabbcc'
// Each cell: a name, the transaction version, the unlocking pushes (hex, each
// at most 75 bytes) and the locking script (hex).
const cells = [
  ['left_nine_bytes_two_pow_64_plus_2', 2, [DATA, '020000000000000001'], 'b402aabb87'],
  ['left_nine_bytes_two_pow_64', 2, [DATA, '000000000000000001'], 'b4'],
  ['left_nine_bytes_high_first_eight', 2, [DATA, 'feffffffffffffff01'], 'b4'],
  ['left_nine_bytes_non_minimal_minus_2_v2', 2, [DATA, '020000000000000080'], 'b4'],
  ['left_nine_bytes_non_minimal_minus_2_v1', 1, [DATA, '020000000000000080'], 'b4'],
  ['left_nine_bytes_int64_min', 2, [DATA, '000000000000008080'], 'b4'],
  ['left_nine_bytes_int64_min_v1', 1, [DATA, '000000000000008080'], 'b4'],
  ['left_nine_bytes_two_pow_63', 2, [DATA, '000000000000008000'], 'b4'],
  ['left_nine_bytes_minus_int64_max', 2, [DATA, 'ffffffffffffff7f80'], 'b4'],
  ['left_nine_bytes_minus_two_pow_64_minus_1', 2, [DATA, 'ffffffffffffffff80'], 'b4'],
  ['left_ten_bytes_minimal', 2, [DATA, '01000000000000000001'], 'b4'],
  ['left_ten_bytes_non_minimal_v1', 1, [DATA, '01000000000000000000'], 'b4'],
  ['left_ten_bytes_non_minimal_v2', 2, [DATA, '01000000000000000000'], 'b4'],
  ['left_eight_bytes_clamped', 2, [DATA, '0200000000000001'], 'b4'],
  ['right_nine_bytes_two_pow_64_plus_1', 2, [DATA, '010000000000000001'], 'b501cc87'],
  ['right_nine_bytes_one_non_minimal_v2', 2, [DATA, '010000000000000000'], 'b501cc87'],
  ['right_hundred_bytes', 2, [DATA], '4c64' + '01' + '00'.repeat(98) + '7f' + 'b501cc87'],
  ['substr_nine_byte_length', 2, [DATA, '01', '010000000000000001'], 'b3'],
  ['substr_nine_byte_offset', 2, [DATA, '010000000000000001', '01'], 'b3'],
  ['substr_nine_byte_operands_in_int64', 2, [DATA, '010000000000000000', '010000000000000000'], 'b301bb87'],
  ['split_nine_bytes', 2, [DATA, '010000000000000001'], '7f'],
  ['split_eight_bytes', 2, [DATA, '0100000000000001'], '7f'],
  ['split_two_pow_31', 2, [DATA, '0000008000'], '7f'],
  ['split_int32_max', 2, [DATA, 'ffffff7f'], '7f'],
  ['split_past_the_data', 2, [DATA, '04'], '7f'],
  ['split_negative', 2, [DATA, '81'], '7f'],
  ['split_non_minimal_eight_byte_one', 2, [DATA, '0100000000000000'], '7f02bbcc8801aa87'],
  // tests/script_int64_operand_witness.rs's locking scripts (no unlocking push)
  ['witness_substr_nine_byte_minus_4', 2, [], '10000102030405060708090a0b0c0d0e0f0904000000000000008054b3040405060787'],
  ['witness_substr_ten_byte_4', 2, [], '10000102030405060708090a0b0c0d0e0f0a0400000000000000000054b3040405060787'],
  ['witness_left_nine_byte_minus_4', 2, [], '10000102030405060708090a0b0c0d0e0f09040000000000000080b4040001020387'],
  ['witness_right_nine_byte_minus_4', 2, [], '10000102030405060708090a0b0c0d0e0f09040000000000000080b5040c0d0e0f87'],
  // tests/script_int64_fold_witness.rs's two default-mode locking scripts
  ['witness_fold_ten_byte_past_int64', 2, [], '10000102030405060708090a0b0c0d0e0f0a000000000000000000040154b3040405060787'],
  ['witness_fold_ten_byte_4', 2, [], '10000102030405060708090a0b0c0d0e0f0a0400000000000000000054b3040405060787']
]

function pushOf(hex) {
  const n = hex.length / 2
  if (n === 0) return '00'
  if (n > 75) throw new Error('push too long')
  return n.toString(16).padStart(2, '0') + hex
}

function run(sdk, version, pushes, lock) {
  const spend = new sdk.Spend({
    sourceTXID: '00'.repeat(32),
    sourceOutputIndex: 0,
    sourceSatoshis: 1,
    lockingScript: sdk.LockingScript.fromHex(lock),
    transactionVersion: version,
    otherInputs: [],
    outputs: [],
    inputIndex: 0,
    unlockingScript: sdk.UnlockingScript.fromHex(pushes.map(pushOf).join('')),
    inputSequence: 0xffffffff,
    lockTime: 0
  })
  try {
    return { valid: spend.validate() }
  } catch (error) {
    return { error: error.message.split('\n')[0] }
  }
}

const cases = cells.map(([name, version, pushes, lock]) => ({
  name,
  version,
  pushes,
  lock,
  pin: run(pin, version, pushes, lock),
  head: run(head, version, pushes, lock)
}))
process.stdout.write(JSON.stringify({
  pin: 'ts-stack@edf6e03 packages/sdk, bundled by bun 1.4.2',
  head: 'ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef packages/sdk, bundled by bun 1.4.2',
  runtime: `Node ${process.version}`,
  note: 'Spend without verifyFlags (the default mode) on each cell',
  cases
}, null, 2) + '\n')
