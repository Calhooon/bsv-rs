// #1679's recorder: what the reference answers for a modular inverse and a
// modular power of every sign of operand and modulus, one cell a row
// (`ts-stack` `packages/sdk/src/primitives/BigNumber.ts`: `invm`, `egcd`,
// `toRed`, `redPow`, `fromRed`; `ReductionContext.ts`: the constructor and
// `pow`). The cells are the fixed rows of
// `src/primitives/bignum_modular_tests.rs`.
//
// The inverse is `new BigNumber(a).invm(new BigNumber(m))`. The reference has
// no modular power on its number type; the power is taken through its
// reduction context, the one door it has:
// `new BigNumber(b).toRed(new ReductionContext(new BigNumber(m))).redPow(new BigNumber(e)).fromRed()`.
// The package does not export `ReductionContext`; the recorder takes the
// class from the instance the exported `Curve` holds (`new Curve().red`).
// A row holds the call as text, its arguments, and the answer in decimal or
// the words the reference threw. Only the unmodified SDK answers. Build the
// bundle at the pin and run under Node 22.18.0:
//   git -C ~/bsv/ts-stack archive <sha> packages/sdk | tar -x -C "$W"
//   (cd "$W/packages/sdk" && bun build mod.ts --target node --format esm --outfile "$W/sdk.mjs")
//   node tests/support/bignum_modular_reference_1679.mjs "$W/sdk.mjs" <sha> "$W/packages/sdk/package.json" tests/vectors/bignum_modular_reference_1679.json
import { readFileSync, writeFileSync } from 'node:fs'

const [bundle, commit, packageJson, out] = process.argv.slice(2, 6)
const { BigNumber, Curve } = await import(bundle)
const ReductionContext = new Curve().red.constructor
if (ReductionContext.name !== 'ReductionContext') throw new Error(`the curve's context is a ${ReductionContext.name}`)
const { name, version } = JSON.parse(readFileSync(packageJson, 'utf8'))

// (operand, modulus)
const INVERSES = [
  [3, 7], [17, 7], [-3, 7], [-10, 7], [-1, 7], [-8, 7], [-6, 7],
  [1, 2], [-1, 2], [3, 1], [0, 1], [-5, 1],
  [0, 7], [7, 7], [-7, 7], [6, 9], [-6, 9],
  [3, 0], [0, 0], [3, -7], [-3, -7], [3, -1], [0, -1]
]
// (base, exponent, modulus)
const POWERS = [
  [3, 5, 7], [-3, 5, 7], [-3, 4, 7], [3, 5, -7], [-3, 5, -7], [-3, 4, -7],
  [3, 0, 7], [-3, 0, 7], [0, 0, 7], [0, 5, 7], [3, 0, -7],
  [3, 0, 1], [3, 5, 1], [0, 0, 1], [-3, 0, 1],
  [3, 0, -1], [3, 5, -1], [-2, 3, -1], [-10, 3, 7], [10, 3, -7]
]

const answer = (f) => {
  try {
    return { ok: true, answer: f().toString(10) }
  } catch (e) {
    return { ok: false, error: String(e && e.message) }
  }
}

const inverse = INVERSES.map(([a, m]) => ({
  call: `new BigNumber(${a}).invm(new BigNumber(${m}))`,
  operand: a,
  modulus: m,
  ...answer(() => new BigNumber(a).invm(new BigNumber(m)))
}))
const power = POWERS.map(([b, e, m]) => ({
  call: `new BigNumber(${b}).toRed(new ReductionContext(new BigNumber(${m}))).redPow(new BigNumber(${e})).fromRed()`,
  base: b,
  exponent: e,
  modulus: m,
  ...answer(() => new BigNumber(b).toRed(new ReductionContext(new BigNumber(m))).redPow(new BigNumber(e)).fromRed())
}))

const vector = {
  recorder: 'tests/support/bignum_modular_reference_1679.mjs',
  reference: { repository: 'ts-stack', commit, package: name, version, node: process.version },
  inverse,
  power
}
writeFileSync(out, JSON.stringify(vector, null, 2) + '\n')
console.log(`${inverse.length} inverse cells, ${power.length} power cells -> ${out}`)
