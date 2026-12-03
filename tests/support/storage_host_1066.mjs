// #1066: record the reference uploader's reading of its storage URL
// (`normalizeStorageHost` over `isPublicNetworkAddress`) on the address
// rule's boundary table.
// Usage: bun storage_host_1066.mjs <ts-stack@57c5f13 packages/sdk/mod.ts> <output.json>
// (`git archive 57c5f13 packages/sdk/src packages/sdk/mod.ts packages/sdk/package.json`;
// bun runs the TypeScript source). No network: the constructor makes no request.
import fs from 'node:fs'
import { pathToFileURL } from 'node:url'

const { StorageUploader } = await import(pathToFileURL(process.argv[2]))

const hosts = []
const add = host => { if (!hosts.includes(host)) hosts.push(host) }

// IPv4: each range's edges.
for (const a of [0, 9, 10, 11, 99, 126, 127, 128, 223, 224, 255]) add(`${a}.1.2.3`)
for (const [a, b] of [[100, 63], [100, 64], [100, 127], [100, 128], [101, 64],
  [169, 253], [169, 254], [169, 255], [168, 254], [170, 254]]) add(`${a}.${b}.1.2`)
for (const a of [171, 172, 173]) for (const b of [15, 16, 31, 32]) add(`${a}.${b}.1.2`)
for (const a of [191, 192, 193]) for (const b of [0, 1, 167, 168, 169]) add(`${a}.${b}.1.2`)
for (const a of [197, 198, 199]) for (const b of [17, 18, 19, 20, 50, 51, 52]) add(`${a}.${b}.1.2`)
for (const a of [202, 203, 204]) for (const b of [0, 1]) add(`${a}.${b}.1.2`)
// IPv4 in the forms WHATWG reads as one: hex, octal, a single number, a trailing dot.
for (const h of ['0x7f.1', '017.0.0.1', '2130706433', '134744072', '8.8.8.8.']) add(h)
// Hostnames of digits and dots that no IPv4 reading takes, and plain domains.
for (const h of ['.', '..', '1.2.3.4..', 'storage.example.com', 'a1.example', '1.example']) add(h)

// IPv6: each range's edges.
for (const h of ['::', '::1', '::2', '1::', '1fff::', '2000::', '3fff::', '4000::',
  '2001:1ff::1', '2001:200::1', '2001:db7::1', '2001:db8::1', '2001:db9::1',
  '3fef::1', '3ff0::1', 'fbff::1', 'fc00::1', 'fd00::1', 'fe00::1', 'fe7f::1',
  'fe80::1', 'febf::1', 'fec0::1', 'feff::1', 'ff00::1', 'ff02::1',
  '2606:4700::1111', '2a00:1450::1']) add(`[${h}]`)

// IPv6 carrying an IPv4 address: the five forms on ten addresses.
const hex = v4 => {
  const [a, b, c, d] = v4.split('.').map(Number)
  return [((a << 8) | b).toString(16), ((c << 8) | d).toString(16)]
}
for (const v4 of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '172.16.0.1', '100.64.0.1',
  '169.254.1.1', '224.0.0.1', '8.8.8.8', '1.1.1.1', '93.184.216.34']) {
  const [x, y] = hex(v4)
  add(`[::ffff:${v4}]`)
  add(`[::${v4}]`)
  add(`[64:ff9b::${v4}]`)
  add(`[2002:${x}:${y}::]`)
  add(`[2002:${x}:${y}::1]`)
}
// Near misses of those forms, on a private and a public address.
for (const v4 of ['127.0.0.1', '8.8.8.8']) {
  for (const h of [`64:ff9b:1::${v4}`, `64:ff9a::${v4}`, `65:ff9b::${v4}`,
    `::fffe:${v4}`, `0:0:0:0:1:ffff:${v4}`, `0:0:0:0:0:1:${v4}`]) add(`[${h}]`)
}

// Global addresses shaped like the special forms, which no special rule
// takes: five nonzero segments before an IPv4-compatible or mapped tail, the
// NAT64 well-known suffix after another prefix, no zero segment at all, and
// a last segment of 1 after nonzero ones.
for (const h of ['2606:1:1:1:1:0:7f00:1', '2606:1:1:1:1:ffff:a00:1', '2606:ff9b::7f00:1',
  '2606:ff9b::a00:1', '2606:1:2:3:4:5:6:7', '2606:1:2:3:4:5:6:1']) add(`[${h}]`)

const cells = hosts.map(host => {
  const url = `https://${host}`
  try {
    const uploader = new StorageUploader({ storageURL: url, wallet: {} })
    return { url, origin: uploader.hosts[0] }
  } catch (error) {
    return { url, error: error.message }
  }
})
fs.writeFileSync(process.argv[3], JSON.stringify({
  reference: 'ts-stack@57c5f13 packages/sdk/src/storage/StorageUploader.ts:136-161, PublicHTTPSFetch.ts:60-146',
  runtime: `bun ${typeof Bun === 'undefined' ? 'none' : Bun.version}`,
  cells
}, null, 1) + '\n')
console.log(`${cells.length} cells`)
