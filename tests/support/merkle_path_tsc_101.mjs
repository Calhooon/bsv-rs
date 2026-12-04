// Records the reference's `convertProofToMerklePath` (ts-stack@57c5f130
// packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts) on the
// cases of tests/vectors/merkle_path_tsc_101.json, read by
// tests/merkle_path_tsc_101.rs.
//
//   git -C ~/bsv/ts-stack archive 57c5f130 packages/sdk/src packages/sdk/mod.ts \
//     packages/wallet/wallet-toolbox/src | tar -x -C <dir>
//   (node_modules/@bsv/sdk under <dir>: a package.json whose exports map "."
//    to mod.ts and "./*" to src/*.ts, beside links to the two)
//   bun tests/support/merkle_path_tsc_101.mjs <dir> > tests/vectors/merkle_path_tsc_101.json
const dir = process.argv[2]
const { convertProofToMerklePath } = await import(`${dir}/packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts`)
const { Hash, Utils } = await import(`${dir}/packages/sdk/mod.ts`)

const rev = hex => Utils.toHex(Utils.toArray(hex, 'hex').reverse())
const parent = (l, r) => rev(Utils.toHex(Hash.hash256(Utils.toArray(rev(l) + rev(r), 'hex'))))
// The txids of a block of `n` transactions: the display hex of SHA-256d of the
// byte i, so the Rust test derives the same ones.
const txids = n => Array.from({ length: n }, (_, i) => rev(Utils.toHex(Hash.hash256([i]))))

// The TSC nodes of the transaction at `index` among `ids`: the sibling at each
// level, `*` where the level has none (the last node of an odd level).
function tsc (ids, index) {
  const nodes = []
  let level = ids.slice()
  let i = index
  while (level.length > 1) {
    const s = i ^ 1
    nodes.push(s < level.length ? level[s] : '*')
    const next = []
    for (let k = 0; k < level.length; k += 2) next.push(parent(level[k], level[k + 1] ?? level[k]))
    level = next
    i = Math.floor(i / 2)
  }
  return { nodes, root: level[0] }
}

function record (name, txid, proof) {
  try {
    const mp = convertProofToMerklePath(txid, proof)
    return { name, txid, ...proof, ok: true, hex: mp.toHex(), root: mp.computeRoot(txid) }
  } catch (e) {
    return { name, txid, ...proof, ok: false, words: e.message }
  }
}

const cases = []
for (const n of [2, 3, 5, 7, 8]) {
  const ids = txids(n)
  for (let index = 0; index < n; index++) {
    const { nodes } = tsc(ids, index)
    cases.push(record(`block_${n}_index_${index}`, ids[index], { index, nodes, height: 800000 + n }))
  }
}
{
  const ids = txids(5)
  const { nodes } = tsc(ids, 4)
  cases.push(record('last_odd_node_the_txid_itself', ids[4], { index: 4, nodes: [ids[4], ...nodes.slice(1)], height: 1 }))
  cases.push(record('upper_case_nodes', ids[3], { index: 3, nodes: tsc(ids, 3).nodes.map(x => x === '*' ? x : x.toUpperCase()), height: 2 }))
}
const h = '22'.repeat(32)
const t = '11'.repeat(32)
const many = k => Array.from({ length: k }, () => h)
cases.push(record('height_at_bound', t, { index: 0, nodes: [h], height: 0x7fffffff }))
cases.push(record('height_past_bound', t, { index: 0, nodes: [h], height: 0x80000000 }))
cases.push(record('index_past_bound', t, { index: 0x80000000, nodes: many(32), height: 1 }))
cases.push(record('height_and_index_past_bound', t, { index: 0x80000000, nodes: many(32), height: 0x80000000 }))
cases.push(record('index_past_bound_and_no_nodes', t, { index: 0x80000000, nodes: [], height: 1 }))
cases.push(record('no_nodes', t, { index: 0, nodes: [], height: 1 }))
cases.push(record('thirty_three_nodes', t, { index: 0, nodes: many(33), height: 1 }))
cases.push(record('thirty_two_nodes_index_at_bound', t, { index: 0x7fffffff, nodes: many(32), height: 1 }))
cases.push(record('thirty_one_nodes_index_at_bound', t, { index: 0x7fffffff, nodes: many(31), height: 1 }))
cases.push(record('thirty_nodes_index_at_two_to_the_thirty', t, { index: 2 ** 30, nodes: many(30), height: 1 }))
cases.push(record('index_at_two_to_the_levels', t, { index: 4, nodes: many(2), height: 1 }))
cases.push(record('index_below_two_to_the_levels', t, { index: 3, nodes: many(2), height: 1 }))
cases.push(record('node_63_digits_at_level_1', t, { index: 0, nodes: [h, '2'.repeat(63)], height: 1 }))
cases.push(record('node_65_digits_at_level_0', t, { index: 0, nodes: ['2'.repeat(65)], height: 1 }))
cases.push(record('node_not_hex_at_level_0', t, { index: 0, nodes: ['zz'.repeat(32)], height: 1 }))
cases.push(record('node_empty_at_level_2', t, { index: 0, nodes: [h, h, ''], height: 1 }))
cases.push(record('node_padded_at_level_0', t, { index: 0, nodes: [' ' + h.slice(1)], height: 1 }))
cases.push(record('node_two_stars', t, { index: 0, nodes: ['**'], height: 1 }))
cases.push(record('index_past_levels_and_node_invalid', t, { index: 8, nodes: ['zz', h], height: 1 }))
cases.push(record('star_at_level_0', t, { index: 0, nodes: ['*'], height: 1 }))
cases.push(record('star_at_level_0_odd_index', t, { index: 1, nodes: ['*'], height: 1 }))
cases.push(record('star_left_of_the_path_above_level_0', t, { index: 2, nodes: [h, '*'], height: 1 }))
cases.push(record('star_right_of_the_path_above_level_0', t, { index: 0, nodes: [h, '*'], height: 1 }))
cases.push(record('node_the_txid_above_level_0', t, { index: 0, nodes: [h, t], height: 1 }))

console.log(JSON.stringify({
  reference: 'ts-stack@57c5f130 packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts',
  recorder: 'tests/support/merkle_path_tsc_101.mjs',
  runtime: `bun ${Bun.version}`,
  cases
}, null, 2))
