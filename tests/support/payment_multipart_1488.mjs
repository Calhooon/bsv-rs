// #1488 recorder: the reference's multipart payment transport, both halves.
// Its two sources are taken as `git archive` writes them, unmodified, bundled
// by bun and run under Node 22:
//   git -C ts-stack archive <commit> packages/sdk/src packages/sdk/package.json \
//     packages/middleware/payment-express-middleware/src | tar -x -C <dir>
//   bun build --target=node --format=esm <dir>/packages/sdk/src/auth/utils/paymentTransport.ts --outfile <out>/client.mjs
//   bun build --target=node --format=esm <dir>/packages/middleware/payment-express-middleware/src/multipartPayment.ts --outfile <out>/door.mjs
//   node tests/support/payment_multipart_1488.mjs <out>/client.mjs <out>/door.mjs <commit> > tests/vectors/payment_multipart_1488.json
// The builder at a fixed boundary, `preparePaymentTransport` (its random
// boundary read back and written as a fixed one of the same length), the limits'
// checks, and the door's reader on the cases of its own test file
// (`__tests/MultipartPayment.test.ts`). No network, no wallet.
import { pathToFileURL } from 'node:url'

const [, , clientPath, doorPath, commit] = process.argv
const client = await import(pathToFileURL(clientPath).href)
const door = await import(pathToFileURL(doorPath).href)
const { buildMultipartPayment, preparePaymentTransport, resolvePaymentTransportLimits } = client
const { parseMultipartPayment, MissingMultipartPayment } = door

const hex = bytes => Buffer.from(bytes).toString('hex')
const outcome = run => {
  try {
    return { ok: run() }
  } catch (error) {
    if (error instanceof MissingMultipartPayment) return { missing: true }
    return { error: { code: error.code ?? null, name: error.name, message: error.message } }
  }
}

// The builder, as `MultipartPayment.test.ts` builds (`buildMultipartPayment(.., 10_000, boundary)`).
const boundary = '----BsvPayment0011223344556677'
const payment = '{"derivationPrefix":"AQ==","derivationSuffix":"Ag==","transaction":"AQID"}'
const type = `multipart/form-data; boundary=${boundary}`
const builder = [
  ['json_utf8', payment, ['application/json; charset=utf-8', Buffer.from('{ "snow": "雪" }\n')], 10000, boundary],
  ['octet_stream', payment, ['application/octet-stream', Buffer.from([0, 255, 128, 13, 10, 0])], 10000, boundary],
  ['empty_text', payment, ['text/plain', Buffer.from('')], 10000, boundary],
  ['inner_multipart', payment, ['multipart/form-data; boundary=inner', Buffer.from('--inner\r\nunchanged\r\n--inner--')], 10000, boundary],
  ['payment_alone', payment, null, 10000, boundary],
  ['quoted_style_boundary_chars', payment, null, 10000, "a'()+_,./:=?-Z9"],
  ['collides_in_payload', payment, ['application/octet-stream', Buffer.from(`abc\r\n--${boundary}not-a-delimiter\r\nend`)], 10000, boundary],
  ['collides_in_payment', `x--${boundary}y`, null, 10000, boundary],
  ['invalid_boundary_space', payment, null, 10000, 'a b'],
  ['invalid_boundary_long', payment, null, 10000, 'b'.repeat(71)],
  ['invalid_boundary_empty', payment, null, 10000, ''],
  ['invalid_payload_type', payment, ['text', Buffer.from('x')], 10000, boundary],
  ['invalid_payload_type_control', payment, ['text/plain\u0001', Buffer.from('x')], 10000, boundary],
  ['payload_type_parameters', payment, ['text/plain ; charset=x', Buffer.from('x')], 10000, boundary],
  ['payload_type_long', payment, [`text/${'a'.repeat(1020)}`, Buffer.from('x')], 10000, boundary],
  ['at_the_limit', payment, null, 250, boundary],
  ['past_the_limit', payment, null, 249, boundary],
  ['zero_limit', payment, null, 0, boundary]
].map(([name, json, payload, maximum, b]) => ({
  name,
  payment_json: json,
  payload: payload === null ? null : { content_type: payload[0], body: hex(payload[1]) },
  maximum_bytes: maximum,
  boundary: b,
  outcome: (r => (r.ok ? { ok: { content_type: r.ok.contentType, body: hex(r.ok.body) } } : r))(
    outcome(() =>
      buildMultipartPayment(json, payload === null ? undefined : { bytes: payload[1], contentType: payload[0] }, maximum, b)
    )
  )
}))

// `preparePaymentTransport`: its fresh boundary is written as a fixed one of the
// same length, so the bytes are comparable.
const fixed = '----BsvPayment' + '0'.repeat(32)
const big = n => JSON.stringify({ derivationPrefix: 'AQ==', derivationSuffix: 'Ag==', transaction: Buffer.alloc(n, 7).toString('base64') })
const transportsOf = text => new Set(text.split(','))
const prepare = [
  ['small_in_header', payment, 'POST', {}, undefined, 'header,multipart', {}],
  ['small_header_only', payment, 'GET', { Authorization: 't' }, undefined, 'header', {}],
  ['large_json_body', big(6200), 'POST', { 'Content-Type': 'application/json; charset=utf-8' }, Buffer.from('{ "utf8": "雪" }\n'), 'header,multipart', {}],
  ['large_no_body', big(6200), 'POST', {}, undefined, 'header,multipart', {}],
  ['large_body_no_type', big(6200), 'PUT', {}, Buffer.from([0, 1, 2]), 'header,multipart', {}],
  ['multipart_only_small', payment, 'POST', {}, Buffer.from([0, 1, 2]), 'multipart', {}],
  ['original_multipart', payment, 'POST', { 'content-type': 'multipart/form-data; boundary=inner' }, Buffer.from('--inner\r\nx\r\n--inner--'), 'header,multipart', {}],
  ['original_multipart_header_only', payment, 'POST', { 'content-type': 'multipart/form-data; boundary=inner' }, Buffer.from('x'), 'header', {}],
  ['large_header_only', big(6200), 'POST', {}, undefined, 'header', {}],
  ['large_get', big(6200), 'GET', {}, undefined, 'header,multipart', {}],
  ['large_head', big(6200), 'head', {}, undefined, 'header,multipart', {}],
  ['body_limit_multipart', big(6200), 'POST', {}, undefined, 'header,multipart', { maxBodyBytes: 1000 }],
  ['payment_limit', big(6200), 'POST', {}, undefined, 'header,multipart', { maxPaymentBytes: 1000 }],
  ['payment_header_bound_lowered', payment, 'POST', {}, undefined, 'header,multipart', { maxPaymentHeaderBytes: 10 }],
  ['body_limit_header', payment, 'POST', {}, Buffer.alloc(2000, 1), 'header,multipart', { maxBodyBytes: 1000 }],
  ['header_budget_edge', payment, 'POST', { Authorization: 'a'.repeat(16384 - 4096 - 4 - 13 - 4 - 13 - payment.length) }, undefined, 'header', {}],
  ['header_budget_edge_past', payment, 'POST', { Authorization: 'a'.repeat(16384 - 4096 - 4 - 13 - 4 - 13 - payment.length + 1) }, undefined, 'header', {}],
  ['duplicate_header', payment, 'POST', { 'Content-Type': 'text/plain', 'content-type': 'text/plain' }, undefined, 'header', {}],
  ['payment_header_dropped', payment, 'POST', { 'X-BSV-Payment': 'old', 'x-bsv-payment': 'older', 'x-bsv-z': 'z' }, undefined, 'header', {}],
  ['invalid_original_type', big(6200), 'POST', { 'content-type': 'nonsense' }, Buffer.from('x'), 'header,multipart', {}]
].map(([name, json, method, headers, body, transports, limits]) => {
  const r = outcome(() => {
    const prepared = preparePaymentTransport(
      json,
      { method, headers, body },
      transportsOf(transports),
      resolvePaymentTransportLimits(limits)
    )
    const fresh = /boundary=(\S+)$/.exec(prepared.headers['content-type'] ?? '')?.[1]
    const swap = text => (fresh === undefined ? text : text.split(fresh).join(fixed))
    const out = {}
    for (const [k, v] of Object.entries(prepared.headers)) out[k] = swap(v)
    return {
      transport: prepared.transport,
      headers: out,
      body: prepared.body === undefined ? null : hex(Buffer.from(swap(Buffer.from(prepared.body).toString('latin1')), 'latin1'))
    }
  })
  return {
    name,
    payment_json: json,
    method,
    headers,
    body: body === undefined ? null : hex(body),
    transports,
    limits,
    outcome: r
  }
})

const limits = [
  ['defaults', {}],
  ['all_at_the_ceiling_but_header', { maxRequestHeaderBytes: 16777216, maxPaymentBytes: 16777216, maxBodyBytes: 16777216 }],
  ['header_zero', { maxPaymentHeaderBytes: 0 }],
  ['request_header_past', { maxRequestHeaderBytes: 16777217 }],
  ['payment_zero', { maxPaymentBytes: 0 }],
  ['body_past', { maxBodyBytes: 16777217 }],
  ['header_past_8192', { maxPaymentHeaderBytes: 8193 }],
  ['header_past_8192_and_body_zero', { maxPaymentHeaderBytes: 8193, maxBodyBytes: 0 }]
].map(([name, given]) => ({ name, given, outcome: outcome(() => resolvePaymentTransportLimits(given)) }))

// The door's reader, on `MultipartPayment.test.ts`'s own cases.
function part(name, body, contentType = 'application/json') {
  return Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\nContent-Type: ${contentType}\r\n\r\n`),
    Buffer.from(body),
    Buffer.from('\r\n')
  ])
}
const wire = (...parts) => Buffer.concat([...parts, Buffer.from(`--${boundary}--\r\n`)])
const one = () => wire(part('x-bsv-payment', payment))
const highBit = offset => {
  const bytes = one()
  bytes[bytes.length - 4 + offset] |= 128
  return bytes
}
const binary = (first, second) =>
  wire(part('x-bsv-payment', payment), part('body', Buffer.concat([Buffer.from(`binary\r\n--${boundary}`), Buffer.from([first, second, 0, 255]), Buffer.from('still payload')]), 'application/octet-stream'))
const header = text => Buffer.from(one().toString().replace('Content-Type: application/json', text))
const reader = [
  ['payment_alone_quoted', one(), `multipart/form-data; boundary="${boundary}"`],
  ['body_then_payment', wire(part('body', 'payload', 'text/plain'), part('x-bsv-payment', payment))],
  ['payment_then_body_json', wire(part('x-bsv-payment', payment), part('body', '{ "snow": "雪" }\n', 'application/json; charset=utf-8'))],
  ['charset_on_payment', wire(part('x-bsv-payment', payment, 'Application/JSON;  Charset=UTF-8'))],
  ['bom_in_payment', wire(part('x-bsv-payment', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(payment)])))],
  ['body_without_type', Buffer.concat([one().subarray(0, -(boundary.length + 6)), Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="body"\r\n\r\nx\r\n--${boundary}--\r\n`)])],
  ['filename_parameter', Buffer.from(one().toString().replace('name="x-bsv-payment"', 'name="x-bsv-payment"; filename="p.json"'))],
  ['final_without_crlf', one().subarray(0, -2)],
  ['empty', wire()],
  ['body_only', wire(part('body', 'only'))],
  ['three_bodies_no_payment', wire(part('body', 'a', 'text/plain'), part('body', 'b', 'text/plain'), part('body', 'c', 'text/plain'))],
  ['payment_twice', wire(part('x-bsv-payment', payment), part('x-bsv-payment', payment))],
  ['body_twice', wire(part('x-bsv-payment', payment), part('body', ''), part('body', ''))],
  ['unexpected_name', wire(part('unexpected', payment))],
  ['payment_plus_unexpected', wire(part('x-bsv-payment', payment), part('other', 'x', 'text/plain'))],
  ['payment_text_plain', wire(part('x-bsv-payment', payment, 'text/plain'))],
  ['truncated', one().subarray(0, -5)],
  ['epilogue', Buffer.concat([one(), Buffer.from('epilogue')])],
  ['transfer_encoding_header', Buffer.from(one().toString().replace('Content-Type:', 'Content-Transfer-Encoding: base64\r\nContent-Type:'))],
  ['content_type_twice', Buffer.from(one().toString().replace('Content-Type:', 'Content-Type: application/json\r\nContent-Type:'))],
  ['bare_line_feeds', Buffer.from(one().toString().replaceAll('\r\n', '\n'))],
  ['payment_not_utf8', wire(part('x-bsv-payment', Buffer.from([255, 255])))],
  ['payment_surrogate', wire(part('x-bsv-payment', Buffer.from([0xed, 0xa0, 0x80])))],
  ['no_boundary_parameter', one(), 'multipart/form-data'],
  ['two_boundaries', one(), `${type}; boundary=second`],
  ['spaced_boundary', one(), 'multipart/form-data; boundary="a b"'],
  ['header_injected', one(), `${type}\r\nx: y`],
  ['upper_case_type', one(), `MULTIPART/Form-Data ;\tBOUNDARY=${boundary}  `],
  ['leading_space_type', one(), ` ${type}`],
  ['high_bit_0', highBit(0)],
  ['high_bit_1', highBit(1)],
  ['high_bit_2', highBit(2)],
  ['high_bit_3', highBit(3)],
  ['binary_141_10', binary(141, 10)],
  ['binary_13_138', binary(13, 138)],
  ['binary_173_45', binary(173, 45)],
  ['binary_45_173', binary(45, 173)],
  ['header_no_colon', header('Content-Type')],
  ['header_empty_name', header(': application/json')],
  ['header_name_space', header('Content Type: application/json')],
  ['header_oversized', header(`Content-Type:${' '.repeat(2050)}`)],
  ['header_at_window', header(`Content-Type:${' '.repeat(1965)}application/json`)],
  ['header_past_window', header(`Content-Type:${' '.repeat(1966)}application/json`)],
  ['body_limit', one(), type, one().length - 1, 1000],
  ['body_at_limit', one(), type, one().length, 1000],
  ['payment_limit', one(), type, 10000, payment.length - 1],
  ['payment_at_limit', one(), type, 10000, payment.length],
  ['payment_type_oversized', wire(part('x-bsv-payment', payment, `application/json;${'x'.repeat(2100)}`))],
  ['payment_type_invalid', wire(part('x-bsv-payment', payment, 'json'))],
  ['body_type_invalid_after_payment', wire(part('x-bsv-payment', payment), part('body', 'x', 'nonsense'))],
  ['boundary_prefix_in_body', wire(part('x-bsv-payment', payment), part('body', `abc\r\n--${boundary}not-a-delimiter\r\nend`, 'application/octet-stream'))],
  ['name_empty', Buffer.from(one().toString().replace('name="x-bsv-payment"', 'name=""'))],
  ['name_128', wire(part('a'.repeat(128), 'x', 'text/plain'))],
  ['name_129', wire(part('a'.repeat(129), 'x', 'text/plain'))],
  ['disposition_upper', Buffer.from(one().toString().replace('form-data; name=', 'FORM-DATA;NAME='))],
  ['disposition_trailing', Buffer.from(one().toString().replace('name="x-bsv-payment"', 'name="x-bsv-payment"; x=1'))],
  ['many_parts', wire(...Array.from({ length: 129 }, () => part('body', 'x', 'text/plain'))), type, 100000],
  ['parts_128_with_payment', wire(part('x-bsv-payment', payment), ...Array.from({ length: 127 }, () => part('o', 'x', 'text/plain'))), type, 100000],
  ['parts_129_with_payment', wire(part('x-bsv-payment', payment), ...Array.from({ length: 128 }, () => part('o', 'x', 'text/plain'))), type, 100000],
  ['opening_missing', Buffer.from(one().toString().replace(`--${boundary}\r\n`, `-${boundary}\r\n`))]
].map(([name, bytes, contentType = type, maxBody = 10000, maxPayment = 1000]) => ({
  name,
  body: hex(bytes),
  content_type: contentType,
  max_body_bytes: maxBody,
  max_payment_bytes: maxPayment,
  outcome: (r =>
    r.ok
      ? {
          ok: {
            payment_json: r.ok.paymentJSON,
            body: r.ok.body === undefined ? null : hex(r.ok.body),
            content_type: r.ok.contentType ?? null
          }
        }
      : r)(outcome(() => parseMultipartPayment(new Uint8Array(bytes), contentType, maxBody, maxPayment)))
}))

process.stdout.write(
  JSON.stringify(
    {
      source: `ts-stack@${commit} packages/sdk/src/auth/utils/paymentTransport.ts and packages/middleware/payment-express-middleware/src/multipartPayment.ts`,
      runtime: `node ${process.version}`,
      prepare_boundary: fixed,
      builder,
      prepare,
      limits,
      reader
    },
    null,
    2
  ) + '\n'
)
