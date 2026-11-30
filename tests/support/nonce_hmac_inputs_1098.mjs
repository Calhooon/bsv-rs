// The #1098 witnesses: the nonce's HMAC inputs in the reference.
//
// Run against @bsv/sdk at ts-stack@57c5f13 with bun (no node_modules):
//   git -C ~/bsv/ts-stack archive 57c5f13 packages/sdk/src packages/sdk/mod.ts \
//     packages/sdk/package.json | tar -x -C "$W"
//   bun tests/support/nonce_hmac_inputs_1098.mjs "$W/packages/sdk/mod.ts" \
//     > tests/vectors/nonce_hmac_inputs_1098.json
//
// `createNonce` (`auth/utils/createNonce.ts:21-44`) draws its 16 bytes from
// `Random(16)`, so each case's nonce is built from fixed bytes with the
// arguments `createNonce` hands `createHmac` (`[2, 'server hmac']`, the key id
// `toUTF8(bytes)`, the counterparty), and the reference's own reader,
// `verifyNonce` (`auth/utils/verifyNonce.ts:39-83`), is asked of it. One
// `createNonce` call through a recording wallet shows those arguments are the
// ones it sends. The older form (`[1, 'server hmac']`, the key id the bytes'
// base64), which this crate issued before #1098, is built by the same wallet
// and asked of the same reader.
import { pathToFileURL } from 'url'

const [sdkPath] = process.argv.slice(2)
const { ProtoWallet, PrivateKey, Utils, Hash, createNonce, verifyNonce } =
  await import(pathToFileURL(sdkPath).href)

const hex = (a) => Utils.toHex(a)
const key = (n) => PrivateKey.fromHex(n.toString(16).padStart(64, '0'))

// One createNonce call, its createHmac arguments recorded.
const probeWallet = new ProtoWallet(key(7))
let seen
const recording = {
  createHmac: async (args, originator) => {
    seen = args
    return await probeWallet.createHmac(args, originator)
  }
}
const probeNonce = await createNonce(recording, 'self')
const probeBytes = Utils.toArray(probeNonce, 'base64').slice(0, 16)
const createNonceArgs = {
  protocolID: seen.protocolID,
  keyID_is_toUTF8_of_data: seen.keyID === Utils.toUTF8(probeBytes),
  data_is_first_16: hex(seen.data) === hex(probeBytes),
  counterparty: seen.counterparty,
  verifies: await verifyNonce(probeNonce, probeWallet, 'self')
}

const sixteen = {
  control_bytes: [...Array(16).keys()],
  ascii_letters: Utils.toArray('abcdefghijklmnop', 'utf8'),
  all_ff: Array(16).fill(0xff),
  leading_bom: [0xef, 0xbb, 0xbf, ...Utils.toArray('abcdefghijklm', 'utf8')],
  two_boms: [0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, ...Utils.toArray('abcdefghij', 'utf8')],
  bom_not_leading: [0x41, 0xef, 0xbb, 0xbf, ...Utils.toArray('abcdefghijkl', 'utf8')],
  invalid_mix: [0xc0, 0x80, 0xed, 0xa0, 0x80, 0xf0, 0x9f, 0x98, 0x41, 0xe2, 0x82, 0xf4, 0x90, 0x80, 0x80, 0x80],
  valid_multibyte: [0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80, 0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0x5a],
  truncated_tail: [...Utils.toArray('abcdefghijklm', 'utf8'), 0xf0, 0x9f, 0x98],
  hashed: Hash.sha256(Utils.toArray('1098', 'utf8')).slice(0, 16)
}

const parties = [
  { name: 'self', root: 1, counterparty: 'self', counterpartyHex: null },
  { name: 'self_other_root', root: 0xdeadbeef, counterparty: 'self', counterpartyHex: null },
  {
    name: 'counterparty',
    root: 2,
    counterparty: key(3).toPublicKey().toString(),
    counterpartyHex: key(3).toPublicKey().toString()
  }
]

const cases = []
for (const party of parties) {
  const wallet = new ProtoWallet(key(party.root))
  for (const [name, bytes] of Object.entries(sixteen)) {
    const keyID = Utils.toUTF8(bytes)
    const { hmac } = await wallet.createHmac({
      protocolID: [2, 'server hmac'],
      keyID,
      data: bytes,
      counterparty: party.counterparty
    })
    const nonce = Utils.toBase64([...bytes, ...hmac])
    const older = await wallet.createHmac({
      protocolID: [1, 'server hmac'],
      keyID: Utils.toBase64(bytes),
      data: bytes,
      counterparty: party.counterparty
    })
    const olderNonce = Utils.toBase64([...bytes, ...older.hmac])
    cases.push({
      name: `${party.name}/${name}`,
      root_key: key(party.root).toHex(),
      counterparty: party.counterpartyHex,
      random: hex(bytes),
      key_id_utf8: hex(Utils.toArray(keyID, 'utf8')),
      nonce,
      reference_verifies: await verifyNonce(nonce, wallet, party.counterparty),
      older_nonce: olderNonce,
      reference_verifies_older: await verifyNonce(olderNonce, wallet, party.counterparty)
    })
  }
}

console.log(JSON.stringify({
  reference: 'ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef packages/sdk',
  runtime: `bun ${Bun.version}`,
  create_nonce_args: createNonceArgs,
  cases
}, null, 2))
