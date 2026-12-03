// #705: record the pinned reference's answers to the result shapes that tell
// apart the mutants the complete mutation run of 2026-12-02 left in the HTTP
// JSON result validator, the wire substrate's frame reader and the origin
// header (`tests/wallet_http_json_kill_705.rs` replays them).
// Build the unmodified SDK: git archive edf6e03 packages/sdk | tar -x -C "$W"
// (cd "$W/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk.mjs")
// Run: node tests/support/http_json_kill_705.mjs "$W/sdk.mjs" "$W" <output.json>
// (recorded under Node v22.18.0; bun 1.4.2 writes the same answers). The fetch is injected: no URL is contacted, no listener started.
// Seeds are #408's recorded valid cases; a large value is an expansion recipe
// in the format of #408's (`marker`, `length`), so the fixture stays small.
import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

const [sdkPath, treePath, outPath] = process.argv.slice(2)
const sdk = await import(pathToFileURL(sdkPath).href)
const { HTTPWalletJSON, HTTPWalletWire } = sdk
const { toOriginHeader } = await import(
  pathToFileURL(`${treePath}/packages/sdk/src/wallet/substrates/utils/toOriginHeader.ts`).href
)
const recorded = JSON.parse(
  readFileSync(new URL('../vectors/http_json_result_values_408.json', import.meta.url))
)
const seed = name => structuredClone(recorded.cases.find(c => c.name === name))

const cases = []
function add (group, name, from, args, result, extra = {}) {
  cases.push({
    name,
    group,
    call: from.call,
    args,
    bodyText: typeof result === 'string' ? result : JSON.stringify(result),
    ...extra
  })
}

// timestamp.rs: revelationTime's clock and zone, read as V8's Date.parse.
const linkage = seed('revealCounterpartyKeyLinkage_valid')
for (const [form, time] of Object.entries({
  one_digit_hour: '2026-10-19T1:00Z',
  zone_hour_24: '2026-10-19T12:00+24:00',
  zone_minute_60: '2026-10-19T12:00+00:60',
  empty_fraction: '2026-10-19T12:00:00.Z',
  fraction_without_seconds: '2026-10-19T12:00.5Z',
  zone_23_59: '2026-10-19T12:00+23:59',
  minutes_only: '2026-10-19T12:00Z'
})) {
  add('timestamp_705', `revelation_time_${form}`, linkage, linkage.args,
    { ...JSON.parse(linkage.bodyText), revelationTime: time })
}

// certificate.rs: the revocation outpoint's reading and the encoded length's
// CompactSize of an index from 253 to 65535.
const listed = seed('listCertificates_valid')
const listedBody = JSON.parse(listed.bodyText)
const withCertificate = changes => {
  const body = structuredClone(listedBody)
  Object.assign(body.certificates[0], changes)
  return body
}
add('certificate_705', 'outpoint_txid_not_hex', listed, listed.args,
  withCertificate({ revocationOutpoint: 'g'.repeat(64) + '.1' }))
add('certificate_705', 'outpoint_index_plus_sign', listed, listed.args,
  withCertificate({ revocationOutpoint: '33'.repeat(32) + '.+1' }))
const marker = 'EXPAND_705_CERTIFICATE_VALUE'
for (const extra of [0, 1]) {
  // 184 bytes beside the value: type and serial (64), two keys (66), the
  // txid (32) and the index 300 (3), one field (1), its name (1 + 4), the
  // value's five-byte length and the eight-byte DER signature.
  add('certificate_705', `encoded_limit_index_300_${extra}`, listed, listed.args,
    withCertificate({ revocationOutpoint: '33'.repeat(32) + '.300', fields: { name: marker } }),
    { expansion: { marker, length: 16 * 1024 * 1024 - 184 + extra } })
}
// certificates.rs: listCertificates' certifier filter, the certifier compared
// ignoring case and the type exactly.
add('certificate_705', 'certifier_not_requested', listed, listed.args,
  withCertificate({ certifier: '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9' }))
add('certificate_705', 'certifier_requested_in_upper_case', listed, listed.args,
  withCertificate({ certifier: listedBody.certificates[0].certifier.toUpperCase() }))

// certificates.rs: an issuance's fields, bound by name alone.
const acquired = seed('acquireCertificate_valid')
const acquiredBody = JSON.parse(acquired.bodyText)
add('certificate_705', 'issuance_extra_field', acquired, acquired.args,
  { ...acquiredBody, fields: { name: 'Zml4dHVyZQ==', extra: 'eA==' } })
add('certificate_705', 'issuance_other_field', acquired, acquired.args,
  { ...acquiredBody, fields: { other: 'eA==' } })

// actions.rs: the signable transaction beside a txid, and a request that
// creates a transaction by its outputs alone beside a sendWith.
const created = seed('createAction_valid')
add('actions_705', 'signable_beside_txid', created, created.args,
  { txid: '33'.repeat(32), signableTransaction: {} })
const output = { lockingScript: '51', satoshis: 1, outputDescription: 'an output' }
add('actions_705', 'outputs_beside_send_with', created,
  { description: 'fixture action', outputs: [output], options: { sendWith: ['44'.repeat(32)] } }, {})

// review_projection.rs: a code-5 member past the double range.
const review = (txid) => '{"isError":true,"code":5,"name":"WERR_REVIEW_ACTIONS","message":"m",' +
  `"txid":${txid},"sendWithResults":[{"txid":"${'aa'.repeat(32)}","status":"sending"}],"reviewActionResults":[{"txid":"${'aa'.repeat(32)}","status":"serviceError"}]}`
const signArgs = { reference: 'UlJSUlJSUlI=', spends: { 0: { unlockingScript: '51' } } }
for (const [form, txid] of Object.entries({ negative: '-1e400', positive: '1e400' })) {
  add('review_705', `review_txid_past_the_double_range_${form}`, { call: 'signAction' }, signArgs,
    review(txid), { status: 400 })
}

for (const c of cases) {
  const text = c.expansion
    ? c.bodyText.replace(c.expansion.marker, 'x'.repeat(c.expansion.length))
    : c.bodyText
  const fetch = async () => new Response(text, {
    status: c.status ?? 200, headers: { 'Content-Type': 'application/json' }
  })
  const wallet = new HTTPWalletJSON('fixtures.invalid', 'http://127.0.0.1:49151', fetch)
  try {
    await wallet[c.call](structuredClone(c.args))
    c.reference = { accepted: true }
  } catch (error) { c.reference = { error: error.message } }
}

// actions.rs: the request's output count at its bound and one past it.
const outputsBound = []
for (const count of [100000, 100001]) {
  const fetch = async () => new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  const wallet = new HTTPWalletJSON('fixtures.invalid', 'http://127.0.0.1:49151', fetch)
  let reference
  try {
    await wallet.createAction({ description: 'fixture action', outputs: Array(count).fill(output) })
    reference = { accepted: true }
  } catch (error) { reference = { error: error.message } }
  outputsBound.push({ count, output, body: '{}', reference })
}

// http_wire.rs: the originator length at 250 and past it; a frame at the
// frame bound, its call code 0.
const wire = []
const label = 'a'.repeat(63)
const host250 = `${label}.${label}.${label}.${'a'.repeat(58)}`
for (const [name, frame] of Object.entries({
  originator_250: [1, 250, ...Buffer.from(host250)],
  originator_251: [1, 251, ...Buffer.from(host250 + 'a')]
})) wire.push({ name, configured: 'example.com', frameHex: Buffer.from(frame).toString('hex') })
wire.push({ name: 'frame_at_bound_call_code_0', configured: 'example.com', zeroedLength: 256 * 1024 * 1024 })
for (const w of wire) {
  let asked = false
  const fetch = async () => { asked = true; return new Response(new Uint8Array([0])) }
  const transport = new HTTPWalletWire(w.configured, 'http://127.0.0.1:49151', fetch)
  const frame = w.zeroedLength ? new Uint8Array(w.zeroedLength) : Uint8Array.from(Buffer.from(w.frameHex, 'hex'))
  try {
    await transport.transmitToWalletUint8Array(frame)
    w.reference = { accepted: true, asked }
  } catch (error) { w.reference = { error: error.message, asked } }
}

// origin.rs: toOriginHeader(originator, 'http').
const origin = ['localhost:3000', 'a:b_c://x', 'example.com', 'http://example.com'].map(originator => {
  try { return { originator, reference: { origin: toOriginHeader(originator, 'http') } } } catch (error) {
    return { originator, reference: { error: error.message } }
  }
})

const runtime = process.versions.bun ? `bun ${process.versions.bun}` : `node ${process.version}`
writeFileSync(outPath, JSON.stringify({ source: 'ts-stack@edf6e03', runtime, cases, outputsBound, wire, origin }, null, 2) + '\n')
for (const c of cases) console.log(c.name, JSON.stringify(c.reference))
for (const o of outputsBound) console.log('outputs', o.count, JSON.stringify(o.reference))
for (const w of wire) console.log(w.name, JSON.stringify(w.reference))
for (const o of origin) console.log(o.originator, JSON.stringify(o.reference))
