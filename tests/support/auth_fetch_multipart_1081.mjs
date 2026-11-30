// #1081 recorder. Run with bun on the reference SDK's TypeScript source as
// `git archive` writes it, unmodified (the argument is its `packages/sdk/mod.ts`):
//   git -C ts-stack archive <commit> packages/sdk/src packages/sdk/mod.ts packages/sdk/package.json | tar -x -C <dir>
//   bun tests/support/auth_fetch_multipart_1081.mjs <dir>/packages/sdk/mod.ts <commit> > tests/vectors/auth_fetch_multipart_1081.json
// It calls AuthFetch's own request serializer with a fixed request nonce and
// writes the bytes it signs; no network, no wallet call.
import { pathToFileURL } from 'node:url'

const [, , modPath, commit] = process.argv
const sdk = await import(pathToFileURL(modPath).href)
const { AuthFetch, ProtoWallet, PrivateKey, Utils } = sdk
const client = new AuthFetch(new ProtoWallet(new PrivateKey(1)))
const url = 'https://multipart-1081.invalid/upload?x=1'
const nonce = Array(32).fill(7)
const body = [...Buffer.from('--b\r\ncontent-disposition: form-data; name="a"\r\n\r\n1\r\n--b--\r\n')]
const cases = [
  ['multipart_with_boundary', 'POST', { 'Content-Type': 'multipart/form-data; boundary=b' }, body],
  ['multipart_quoted_boundary_and_parameter', 'POST', { 'content-type': 'multipart/form-data; boundary="b"; charset=utf-8', 'x-bsv-z': 'z' }, body],
  ['multipart_upper_case', 'PUT', { 'CONTENT-TYPE': 'MULTIPART/FORM-DATA;boundary=b' }, body],
  ['multipart_spaced_media_type', 'POST', { 'Content-Type': ' multipart/form-data ; boundary=b ' }, body],
  ['multipart_ecmascript_white_space', 'POST', { 'Content-Type': '﻿multipart/form-data﻿; boundary=b' }, body],
  ['multipart_without_parameters', 'POST', { 'Content-Type': 'multipart/form-data' }, body],
  ['multipart_without_body', 'POST', { 'Content-Type': 'multipart/form-data; boundary=b', Authorization: 't' }, undefined],
  ['multipart_mixed_is_cut', 'POST', { 'Content-Type': 'multipart/mixed; boundary=b' }, body],
  ['json_with_charset_is_cut', 'POST', { 'Content-Type': 'application/json; charset=utf-8' }, undefined],
  ['form_data_prefix_is_cut', 'POST', { 'Content-Type': 'multipart/form-datax; boundary=b' }, body],
  ['multipart_parameter_names_json_without_body', 'POST', { 'Content-Type': 'multipart/form-data; boundary=application/json' }, undefined]
]
const out = []
for (const [name, method, headers, bytes] of cases) {
  const writer = await client.serializeRequest(method, headers, bytes, new URL(url), nonce)
  out.push({
    name,
    method,
    headers,
    body: bytes === undefined ? null : Utils.toHex(bytes),
    payload: Utils.toHex(writer.toArray())
  })
}
process.stdout.write(JSON.stringify({
  source: `ts-stack@${commit} packages/sdk/src/auth/clients/AuthFetch.ts serializeRequest`,
  runtime: `bun ${Bun.version}`,
  url,
  request_nonce: Utils.toHex(nonce),
  cases: out
}, null, 2) + '\n')
