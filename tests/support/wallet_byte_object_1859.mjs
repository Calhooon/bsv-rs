// #1859's recorder: what the reference's reader of a wallet call's byte member
// answers for each JSON text of one (`normalizeBRC100ByteArray`,
// `ts-stack@edf6e03` `packages/sdk/src/wallet/BRC100ByteEncoding.ts:45-86`),
// the member read by `JSON.parse` before it, as the reference's transports do.
//
// A row is the member's text, or `entries` for a long object form: the object
// `JSON.stringify` writes of a Uint8Array of that length whose byte `i` is
// `i % 256`. Its answer is the bytes as hex, `length` and `sha256` of them for a
// long one, or null where the reference reads no bytes. Only the unmodified SDK
// answers. Build the bundle at the pin and run under Node 22.18.0:
//   git -C ~/bsv/ts-stack archive edf6e03 packages/sdk | tar -x -C "$W"
//   (cd "$W/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk.mjs")
//   node tests/support/wallet_byte_object_1859.mjs "$W/sdk.mjs" edf6e03 tests/vectors/wallet_byte_object_1859.json
import { createHash } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const [bundle, commit, out] = process.argv.slice(2, 5)
const { normalizeBRC100ByteArray } = await import(bundle)

const LONG = [255, 100_000]
const TEXTS = [
  // the object form, its keys in order and out of it
  '{"0":7}', '{"0":1,"1":2}', '{"0":0,"1":255}', '{"1":2,"0":1}', '{"2":3,"0":1,"1":2}',
  '{"10":10,"9":9,"8":8,"7":7,"6":6,"5":5,"4":4,"3":3,"2":2,"1":1,"0":0}',
  ' { "0" : 1 , "1" : 2 } ', '{"\\u0030":1,"\\u0031":2}',
  // a repeated key, whatever its earlier value was
  '{"0":9,"0":1}', '{"0":1,"1":2,"0":3}', '{"0":1,"0":256}', '{"0":256,"0":1}', '{"0":"x","0":1}',
  '{"0":null,"0":1}', '{"0":true,"0":1}', '{"0":[1,[2]],"0":1}', '{"0":{"0":[]},"0":1}',
  '{"0":-1,"0":1}', '{"0":1.5,"0":1}', '{"1":1,"1":2}', '{"0":1e400,"0":1}', '{"0":"\\ud800","0":1}',
  // no key, a missing index
  '{}', '{"1":1}', '{"0":1,"2":3}', '{"1":2,"2":3}', '{"4294967295":1}', '{"0":1,"4294967295":2}',
  '{"268435455":1}', '{"18446744073709551616":1}',
  // a key that is no index
  '{"00":1}', '{"0":1,"01":2}', '{"+0":1}', '{"-0":1}', '{"0":1,"-1":2}', '{"0.0":1}', '{"0":1,"1.0":2}',
  '{"0e0":1}', '{"0":1,"1e0":2}', '{"":1}', '{" 0":1}', '{"0x0":1}', '{"\\u0660":1}', '{"0":1,"length":1}',
  '{"0":1,"__proto__":2}', '{"type":"Buffer","data":[1,2]}',
  // a value that is no byte
  '{"0":256}', '{"0":-1}', '{"0":1.5}', '{"0":"1"}', '{"0":""}', '{"0":null}', '{"0":true}', '{"0":[1]}',
  '{"0":{"0":1}}', '{"0":1,"1":256}', '{"0":1e400}', '{"0":18446744073709551616}', '{"a":{"0":1}}',
  // a value that is one in another spelling
  '{"0":1.0}', '{"0":-0}', '{"0":-0.0}', '{"0":2e0}', '{"0":2.55e2}', '{"0":1e-400}',
  // the array form
  '[]', '[0]', '[1,2,255]', '[256]', '[-1]', '[1.5]', '["1"]', '[null]', '[[1]]', '[1.0]', '[-0]', '[2e0]',
  // neither form
  '"0102"', '""', '"AQI="', '7', 'true', 'null'
]

const objectOf = (length) => JSON.stringify(Uint8Array.from({ length }, (_, i) => i % 256))
const read = (text) => {
  const bytes = normalizeBRC100ByteArray(JSON.parse(text))
  return bytes === undefined ? null : Buffer.from(bytes)
}
const rows = [
  ...LONG.map((entries) => {
    const bytes = read(objectOf(entries))
    return { entries, length: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }
  }),
  ...TEXTS.map((text) => ({ text, bytes: read(text)?.toString('hex') ?? null }))
]
const head = {
  recorder: 'tests/support/wallet_byte_object_1859.mjs',
  source: `ts-stack@${commit} packages/sdk/src/wallet/BRC100ByteEncoding.ts:45-86`,
  node: process.version
}
writeFileSync(out, `{\n${Object.entries(head).map(([k, v]) => `  "${k}": ${JSON.stringify(v)},\n`).join('')}  "rows": [\n${
  rows.map((row) => `    ${JSON.stringify(row)}`).join(',\n')}\n  ]\n}\n`)
