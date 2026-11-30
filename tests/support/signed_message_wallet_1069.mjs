// The #1069 witness: the reference's `signWithWallet` bytes, its wallet calls
// and its refusal words, which `messages::sign_with_wallet` must reproduce.
//
// Run against @bsv/sdk at ts-stack@57c5f13 bundled with bun (no node_modules):
//   git -C ~/bsv/ts-stack archive 57c5f13 packages/sdk | tar -x -C "$W"
//   (cd "$W/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk.mjs")
//   ~/.nvm/versions/node/v22.18.0/bin/node tests/support/signed_message_wallet_1069.mjs \
//     "$W/sdk.mjs" > tests/vectors/signed_message_wallet_1069.json
//
// The SDK's `Random` reads `globalThis.crypto.getRandomValues`; it is replaced
// before the bundle is imported, so the key ID `signWithWallet` draws is the
// one each case names (`SignedMessage.ts:74-121` at 57c5f13, the key ID drawn
// once per call). Each case signs through a `ProtoWallet` over scalar 15,
// wrapped to record the calls it is asked, in order.
import { pathToFileURL } from 'url'

let nextKeyId = null
Object.defineProperty(globalThis, 'crypto', {
  configurable: true,
  value: {
    getRandomValues (a) {
      if (nextKeyId === null || nextKeyId.length !== a.length) {
        throw new Error('unexpected draw of ' + a.length + ' bytes')
      }
      a.set(nextKeyId)
      nextKeyId = null
      return a
    }
  }
})

const [sdkPath] = process.argv.slice(2)
const { PrivateKey, ProtoWallet, SignedMessage, Utils } = await import(pathToFileURL(sdkPath).href)

const sender = new PrivateKey(15)
const recipient = new PrivateKey(21)

const recording = (inner, overrides = {}) => {
  const calls = []
  return {
    calls,
    async getPublicKey (args, originator) {
      calls.push({ call: 'getPublicKey', args, originator: originator ?? null })
      if (overrides.getPublicKey) return await overrides.getPublicKey(args)
      return await inner.getPublicKey(args, originator)
    },
    async createSignature (args, originator) {
      calls.push({
        call: 'createSignature',
        args: { ...args, data: Utils.toHex(args.data) },
        originator: originator ?? null
      })
      if (overrides.createSignature) return await overrides.createSignature(args)
      return await inner.createSignature(args, originator)
    }
  }
}

const keyIdOf = (n) => Array.from({ length: 32 }, (_, i) => (n * 37 + i * 11) & 0xff)

const signed = []
const messages = [[], [1, 2, 4, 8, 16, 32], Array.from(Buffer.from('BRC-77 through a wallet'))]
let n = 1
for (const message of messages) {
  for (const verifier of [null, recipient.toPublicKey()]) {
    for (const originator of [null, 'app.example']) {
      const keyId = keyIdOf(n++)
      nextKeyId = keyId
      const wallet = recording(new ProtoWallet(sender))
      const out = await SignedMessage.signWithWallet(
        message,
        wallet,
        verifier ?? undefined,
        originator ?? undefined
      )
      signed.push({
        message: Utils.toHex(message),
        verifier: verifier === null ? null : verifier.toString(),
        originator,
        key_id: Utils.toHex(keyId),
        signed: Utils.toHex(out),
        calls: wallet.calls,
        verifies: verifier === null
          ? SignedMessage.verify(message, out)
          : SignedMessage.verify(message, out, recipient)
      })
    }
  }
}

const refusal = async (name, overrides, verifier, message = [1, 2, 4, 8, 16, 32]) => {
  const keyId = keyIdOf(n++)
  nextKeyId = keyId
  const wallet = recording(new ProtoWallet(sender), overrides)
  let result
  try {
    const out = await SignedMessage.signWithWallet(message, wallet, verifier)
    result = { signed: Utils.toHex(out) }
  } catch (e) {
    result = { error: String(e.message) }
  }
  nextKeyId = null
  return { name, key_id: Utils.toHex(keyId), verifier: verifier ? verifier.toString() : null, calls: wallet.calls.map((c) => c.call), ...result }
}

const reported = new PrivateKey(16).toPublicKey().toString()
const refusals = [
  await refusal('identity_key_refused', { getPublicKey: async () => { throw new Error('Permission denied') } }),
  await refusal('anyone_signature_under_another_identity_key', { getPublicKey: async () => ({ publicKey: reported }) }),
  await refusal('anyone_signature_malformed', { createSignature: async () => ({ signature: [0x30, 0x01, 0x00] }) }),
  await refusal('designated_signature_under_another_identity_key', { getPublicKey: async () => ({ publicKey: reported }) }, recipient.toPublicKey()),
  await refusal('message_past_sixteen_mebibytes', {}, undefined, new Array(16 * 1024 * 1024 + 1).fill(0))
]

process.stdout.write(JSON.stringify({
  description: "The reference's signWithWallet (#1069): the bytes over a ProtoWallet of scalar 15 with the key ID fixed, the wallet calls in order, and the refusals; recorded by tests/support/signed_message_wallet_1069.mjs",
  reference: 'ts-stack@57c5f13 packages/sdk',
  node: process.version,
  sender_scalar: 15,
  recipient_scalar: 21,
  reported_identity: reported,
  signed,
  refusals
}, null, 2) + '\n')
