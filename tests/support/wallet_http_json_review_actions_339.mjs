// The #339 witnesses: a wallet's code-5 bodies as the reference's
// HTTPWalletJSON reads them (`ts-stack@edf6e03`
// `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:117-241`, `:330-341`).
//
// Run against @bsv/sdk at ts-stack@edf6e03 bundled with bun (no node_modules):
//   git -C <ts-stack> archive edf6e03 packages/sdk | tar -x -C "$W"
//   (cd "$W/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk.mjs")
//   ~/.nvm/versions/node/v22.18.0/bin/node tests/support/wallet_http_json_review_actions_339.mjs \
//     "$W/sdk.mjs" tests/vectors/wallet_http_json_review_actions_339.json
//
// For each case it serves the body at the status to the reference's client
// through a fetch that answers it, after the call made with the case's
// args, and records the outcome: the `WERR_REVIEW_ACTIONS` with its five
// members (`review`; bytes as hex) or the words of what it threw
// (`error`). The competing transaction and its BEEF are #327's
// (`identity_revocation_checks_327.json`); a body holds the BEEF as
// `$BEEF`, an outcome as hex. Two bodies hold it in the historical object
// form `JSON.stringify(new Uint8Array(..))` wrote (`{"0": .., "1": ..}`),
// which the reference's `normalizeBRC100WalletByteFields` reads back as
// bytes before the error is read (`BRC100ByteEncoding.ts:52-71`, `:164-190`;
// `HTTPWalletJSON.ts:326-328`), as `$BEEF_OBJECT`.
//
// Two bodies are 200 answers, which the reference normalizes the same way
// before `validateWalletResult` (`HTTPWalletJSON.ts:322-341`): a
// createAction's `tx` in the object form, and a signAction's `tx` with
// every byte written as an integral float (`1.0`), `$BEEF_FLOAT` in the
// body, the text written with each byte as `<n>.0` (`JSON.stringify`
// writes `1`). An answer is recorded as its `txid` and `tx` (hex).

// The `--internalize-1058` mode (#1058) records instead the body the
// reference's wallet writes when its internalizeAction is held
// (`WalletError.unknownToJson(new WERR_REVIEW_ACTIONS(ndrs, swrs, r.txid))`,
// `WalletError.ts:31-43`, `wallet-toolbox/src/Wallet.ts:1543-1550`) and what
// the reference's client answers to it (`HTTPWalletJSON.ts:209-212`):
//   ~/.nvm/versions/node/v22.18.0/bin/node tests/support/wallet_http_json_review_actions_339.mjs \
//     --internalize-1058 "$W/sdk.mjs" tests/vectors/wallet_http_json_review_actions_1058.json <atomic hex>
// The request's `tx` is the Atomic BEEF this crate's writer builds
// (`tests/wallet_http_json_review_actions_1058.rs`, `atomic`: a parent
// proven alone at height 800,000 and its child spending it, the shape of
// #105's `signed` witness; the reference's argument check asks for a
// complete Atomic BEEF), handed in as hex, written as its SHA-256
// (`atomic_sha256`, so the BEEF seed census of #621 does not read it) and as
// `$ATOMIC` in an args; the subject is its txid as the reference reads it.

import { readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

const internalize1058 = process.argv[2] === '--internalize-1058'
const [sdkPath, outPath, atomicHex] = process.argv.slice(internalize1058 ? 3 : 2)
const sdk = await import(sdkPath)
const { HTTPWalletJSON, Transaction, Utils } = sdk
const competing = JSON.parse(
  readFileSync(new URL('../vectors/identity_revocation_checks_327.json', import.meta.url))
).competing

const C = competing.txid
const BEEF = Utils.toArray(competing.beef, 'hex')
const A = 'aa'.repeat(32)
const B = 'bb'.repeat(32)
const WORDS = 'Undelayed createAction or signAction results require review.'

const sign = (options) => ({
  reference: 'UlJSUlJSUlI=',
  spends: { 0: { unlockingScript: '51' } },
  ...(options === undefined ? {} : { options })
})
const create = (options, outputs = true) => ({
  description: 'review the action',
  ...(outputs ? { outputs: [{ lockingScript: '51', satoshis: 1, outputDescription: 'an output' }] } : {}),
  ...(options === undefined ? {} : { options })
})
const envelope = (members) => ({
  isError: true, code: 5, name: 'WERR_REVIEW_ACTIONS', message: WORDS, ...members
})
const signBody = (members) => envelope({
  txid: A,
  sendWithResults: [{ txid: A, status: 'failed' }],
  reviewActionResults: [{ txid: A, status: 'doubleSpend', competingTxs: [C], competingBeef: BEEF }],
  ...members
})
// The createAction the competing transaction answers: its outputs, version
// and lock time (`validateCreateActionTransaction`, `WalletResultValidation.ts`)
const competingTx = Transaction.fromBEEF(BEEF, C)
const createCompeting = {
  description: 'review the action',
  outputs: competingTx.outputs.map((o) => ({
    lockingScript: o.lockingScript.toHex(), satoshis: o.satoshis, outputDescription: 'an output'
  })),
  ...(competingTx.version === 1 ? {} : { version: competingTx.version }),
  ...(competingTx.lockTime === 0 ? {} : { lockTime: competingTx.lockTime }),
  options: { noSend: true }
}
// The signAction the competing transaction answers: its input 0's
// unlocking script (`validateSignActionTransaction`, `WalletResultValidation.ts:1208-1240`)
const signCompeting = {
  reference: 'UlJSUlJSUlI=',
  spends: { 0: { unlockingScript: competingTx.inputs[0].unlockingScript.toHex() } }
}
if (internalize1058) {
  await recordInternalize1058()
  process.exit(0)
}

const result = (members) => ({ txid: A, status: 'doubleSpend', ...members })
const BEEF_OBJECT = Object.fromEntries(BEEF.map((b, i) => [String(i), b]))
const BEEF_FLOAT = '$BEEF_FLOAT'
const BEEF_FLOAT_TEXT = `[${BEEF.map((b) => `${b}.0`).join(',')}]`

const cases = [
  ['sign_double_spend', 'signAction', sign({ sendWith: [B] }), 400, signBody({
    sendWithResults: [{ txid: B, status: 'failed' }, { txid: A, status: 'sending' }],
    reviewActionResults: [
      result({ competingTxs: [C], competingBeef: BEEF }),
      { txid: B, status: 'serviceError' }
    ]
  })],
  ['create_txid_and_change', 'createAction', create({ noSend: true }), 400, envelope({
    txid: C, noSendChange: [`${C}.1`], sendWithResults: [],
    reviewActionResults: [{ txid: C, status: 'success' }]
  })],
  ['create_five_members', 'createAction', createCompeting, 400, envelope({
    txid: C, tx: BEEF, noSendChange: [`${C}.0`], sendWithResults: [],
    reviewActionResults: [{ txid: C, status: 'invalidTx' }]
  })],
  ['create_tx_object_form', 'createAction', createCompeting, 400, envelope({
    txid: C, tx: BEEF_OBJECT, noSendChange: [`${C}.0`], sendWithResults: [],
    reviewActionResults: [{ txid: C, status: 'invalidTx' }]
  })],
  ['create_tx_outputs_not_requested', 'createAction', create({ noSend: true }), 400, envelope({
    txid: C, tx: BEEF, sendWithResults: [], reviewActionResults: [{ txid: C, status: 'invalidTx' }]
  })],
  ['envelope_is_error_not_true', 'signAction', sign(), 400, signBody({ isError: 'yes' })],
  ['message_over_4096_bytes', 'signAction', sign(), 400, signBody({ message: 'x'.repeat(4097) })],
  ['send_with_results_absent', 'signAction', sign(), 400, signBody({ sendWithResults: undefined })],
  ['review_results_not_an_array', 'signAction', sign(), 400, signBody({ reviewActionResults: {} })],
  ['review_result_not_an_object', 'signAction', sign(), 400, signBody({ reviewActionResults: [7] })],
  ['review_result_txid_unknown', 'signAction', sign(), 400, signBody({
    reviewActionResults: [{ txid: B, status: 'success' }]
  })],
  ['review_result_txid_repeated', 'signAction', sign(), 400, signBody({
    reviewActionResults: [{ txid: A, status: 'success' }, { txid: A, status: 'success' }]
  })],
  ['review_result_status_unknown', 'signAction', sign(), 400, signBody({
    reviewActionResults: [{ txid: A, status: 'pending' }]
  })],
  ['competing_on_success', 'signAction', sign(), 400, signBody({
    reviewActionResults: [{ txid: A, status: 'success', competingTxs: [C] }]
  })],
  ['competing_txs_not_hex', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingTxs: ['zz'] })]
  })],
  ['competing_txs_the_reviewed', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingTxs: [A] })]
  })],
  ['competing_txs_repeated', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingTxs: [C, C] })]
  })],
  ['competing_beef_without_txs', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingBeef: BEEF })]
  })],
  ['competing_beef_object_form', 'signAction', sign({ sendWith: [B] }), 400, signBody({
    sendWithResults: [{ txid: B, status: 'failed' }, { txid: A, status: 'sending' }],
    reviewActionResults: [
      result({ competingTxs: [C], competingBeef: BEEF_OBJECT }),
      { txid: B, status: 'serviceError' }
    ]
  })],
  ['competing_beef_without_the_txid', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingTxs: [B], competingBeef: BEEF })]
  })],
  ['competing_beef_not_a_beef', 'signAction', sign(), 400, signBody({
    reviewActionResults: [result({ competingTxs: [C], competingBeef: [1, 2, 3] })]
  })],
  ['sign_txid_absent', 'signAction', sign(), 400, signBody({
    txid: undefined, sendWithResults: []
  })],
  ['sign_txid_31_bytes', 'signAction', sign(), 400, signBody({ txid: 'aa'.repeat(31) })],
  ['sign_txid_odd_length', 'signAction', sign(), 400, signBody({ txid: 'abc' })],
  ['sign_no_send_change', 'signAction', sign(), 400, signBody({ noSendChange: [`${A}.0`] })],
  ['no_send_change_not_canonical', 'createAction', create({ noSend: true }), 400, envelope({
    txid: C, noSendChange: [`${C}.01`], sendWithResults: [],
    reviewActionResults: [{ txid: C, status: 'success' }]
  })],
  ['no_send_change_of_another_tx', 'createAction', create({ noSend: true }), 400, envelope({
    txid: C, noSendChange: [`${A}.0`], sendWithResults: [],
    reviewActionResults: [{ txid: C, status: 'success' }]
  })],
  ['send_with_status_unknown', 'signAction', sign(), 400, signBody({
    sendWithResults: [{ txid: A, status: 'done' }]
  })],
  ['send_with_txid_unknown', 'signAction', sign(), 400, signBody({
    sendWithResults: [{ txid: B, status: 'failed' }]
  })],
  ['send_with_txid_repeated', 'signAction', sign(), 400, signBody({
    sendWithResults: [{ txid: A, status: 'failed' }, { txid: A, status: 'sending' }]
  })],
  ['create_deferred_signing', 'createAction', create({ signAndProcess: false }), 400, envelope({
    txid: C, sendWithResults: [], reviewActionResults: [{ txid: C, status: 'success' }]
  })],
  ['create_txid_absent', 'createAction', create(), 400, envelope({
    sendWithResults: [], reviewActionResults: []
  })],
  ['create_tx_of_another_txid', 'createAction', create(), 400, envelope({
    txid: A, tx: BEEF, sendWithResults: [], reviewActionResults: [{ txid: A, status: 'success' }]
  })],
  ['create_tx_not_a_beef', 'createAction', create(), 400, envelope({
    txid: C, tx: [1, 2, 3], sendWithResults: [], reviewActionResults: [{ txid: C, status: 'success' }]
  })],
  ['create_tx_without_txid', 'createAction', create({ sendWith: [B] }, false), 400, envelope({
    tx: BEEF, sendWithResults: [{ txid: B, status: 'sending' }],
    reviewActionResults: [{ txid: B, status: 'success' }]
  })],
  ['create_no_outcome', 'createAction', create({ sendWith: [B] }, false), 400, envelope({
    sendWithResults: [], reviewActionResults: [{ txid: B, status: 'success' }]
  })],
  ['another_call', 'listActions', { labels: ['a label'] }, 400, signBody({})],
  ['review_at_status_500', 'signAction', sign(), 500, signBody({})],
  ['no_results', 'signAction', sign(), 400, envelope({})],
  ['create_success_tx_object_form', 'createAction', createCompeting, 200, {
    txid: C, tx: BEEF_OBJECT, noSendChange: [`${C}.0`]
  }],
  ['sign_success_tx_integral_floats', 'signAction', signCompeting, 200, { txid: C, tx: BEEF_FLOAT }]
]

const hex = (bytes) => Utils.toHex(Array.from(bytes))

const out = []
for (const [name, call, args, status, body] of cases) {
  const text = JSON.stringify(body).replace(`"${BEEF_FLOAT}"`, BEEF_FLOAT_TEXT)
  const fetch = async () => {
    const bytes = new TextEncoder().encode(text)
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: () => null },
      body: null,
      arrayBuffer: async () => bytes.buffer
    }
  }
  const wallet = new HTTPWalletJSON('example.com', 'http://localhost:3321', fetch)
  let outcome
  try {
    const r = await wallet[call](structuredClone(args))
    outcome = { answered: { txid: r.txid ?? null, tx: r.tx === undefined ? null : hex(r.tx) } }
  } catch (e) {
    if (e?.name === 'WERR_REVIEW_ACTIONS') {
      outcome = {
        review: {
          message: e.message,
          reviewActionResults: e.reviewActionResults.map((r) => ({
            txid: r.txid,
            status: r.status,
            ...(r.competingTxs === undefined ? {} : { competingTxs: r.competingTxs }),
            ...(r.competingBeef === undefined ? {} : { competingBeef: hex(r.competingBeef) })
          })),
          sendWithResults: e.sendWithResults,
          txid: e.txid ?? null,
          tx: e.tx === undefined ? null : hex(e.tx),
          noSendChange: e.noSendChange ?? null
        }
      }
    } else {
      outcome = { error: e.message }
    }
  }
  // the competing BEEF written once, as `$BEEF` (or `$BEEF_OBJECT`,
  // `$BEEF_FLOAT`) in a body (the reader substitutes the bytes of #327's vector)
  const recorded = JSON.parse(JSON.stringify(body, (_, v) =>
    v === BEEF ? '$BEEF' : v === BEEF_OBJECT ? '$BEEF_OBJECT' : v))
  out.push({ name, call, args, status, body: recorded, reference: outcome })
}
writeFileSync(outPath, JSON.stringify({ source: 'ts-stack@edf6e03', cases: out }, null, 2) + '\n')
for (const c of out) console.log(c.name, JSON.stringify(c.reference).slice(0, 140))

// #1058: the held internalizeAction's body, written by the reference's
// wallet, and the reference client's answer to it and to its neighbours.
async function recordInternalize1058 () {
  const { WalletError, WERR_REVIEW_ACTIONS } = sdk
  const atomic = Utils.toArray(atomicHex, 'hex')
  const S = Transaction.fromAtomicBEEF(atomic).id('hex')
  const args = {
    tx: atomic,
    outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'held payments' } }],
    description: 'a held payment'
  }
  const held = JSON.parse(WalletError.unknownToJson(
    new WERR_REVIEW_ACTIONS([{ txid: S, status: 'serviceError' }], [{ txid: S, status: 'sending' }], S)
  ))
  const cases = [
    ['held_payment', 'internalizeAction', args, 400, held],
    ['held_message_too_long', 'internalizeAction', args, 400, { ...held, message: 'x'.repeat(4097) }],
    ['held_not_an_error', 'internalizeAction', args, 400, { ...held, isError: false }],
    ['held_answered_to_list_outputs', 'listOutputs', { basket: 'held payments' }, 400, held]
  ]
  const out = []
  for (const [name, call, callArgs, status, body] of cases) {
    const text = JSON.stringify(body)
    const fetch = async () => {
      const bytes = new TextEncoder().encode(text)
      return {
        ok: status >= 200 && status < 300,
        status,
        headers: { get: () => null },
        body: null,
        arrayBuffer: async () => bytes.buffer
      }
    }
    const wallet = new HTTPWalletJSON('example.com', 'http://localhost:3321', fetch)
    let outcome
    try {
      const r = await wallet[call](structuredClone(callArgs))
      outcome = { answered: r }
    } catch (e) {
      outcome = e?.name === 'WERR_REVIEW_ACTIONS'
        ? { review: { message: e.message, reviewActionResults: e.reviewActionResults, sendWithResults: e.sendWithResults, txid: e.txid ?? null } }
        : { error: e.message }
    }
    const recorded = callArgs === args ? { ...args, tx: '$ATOMIC' } : callArgs
    out.push({ name, call, args: recorded, status, body, reference: outcome })
  }
  writeFileSync(outPath, JSON.stringify({
    source: 'ts-stack@edf6e03', subject: S, atomic_sha256: createHash('sha256').update(Buffer.from(atomicHex, 'hex')).digest('hex'), cases: out
  }, null, 2) + '\n')
  for (const c of out) console.log(c.name, JSON.stringify(c.reference).slice(0, 140))
}
