import {
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_DK_BYTES,
  ML_KEM_768_EK_BYTES,
  ML_KEM_768_SEED_BYTES,
  ML_KEM_768_SS_BYTES,
  pureCheckEk,
  pureDecaps,
  pureEncapsDeterministic,
  pureKeygenFromSeed,
  sha3_256,
} from './ml-kem-768-pure.js'
import {
  getWasmExportsSync,
  initMlKemWasm,
  wasmCheckEk,
  wasmDecaps,
  wasmDecapsFromSeed,
  wasmEncapsDeterministic,
  wasmKeygenFromSeed,
  wasmLoaded,
} from './ml-kem-wasm.js'

export {
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_DK_BYTES,
  ML_KEM_768_EK_BYTES,
  ML_KEM_768_SEED_BYTES,
  ML_KEM_768_SS_BYTES,
  initMlKemWasm,
  pureCheckEk,
  pureDecaps,
  pureEncapsDeterministic,
  pureKeygenFromSeed,
  sha3_256,
}

function randomBytes32(): Uint8Array {
  const out = new Uint8Array(32)
  globalThis.crypto.getRandomValues(out)
  return out
}

export function mlKemBackend(): 'wasm' | 'pure-ts' {
  return getWasmExportsSync() !== null || wasmLoaded() ? 'wasm' : 'pure-ts'
}

export function mlKem768CheckEk(ek: Uint8Array): boolean {
  if (ek.length !== ML_KEM_768_EK_BYTES) return false
  const ex = getWasmExportsSync()
  return ex ? wasmCheckEk(ex, ek) : pureCheckEk(ek)
}

export function mlKem768KeygenFromSeed(d: Uint8Array, z: Uint8Array): { ek: Uint8Array; dk: Uint8Array } {
  if (d.length !== ML_KEM_768_SEED_BYTES || z.length !== ML_KEM_768_SEED_BYTES) {
    throw new Error('ML-KEM-768 seeds must be 32 bytes')
  }
  const ex = getWasmExportsSync()
  return ex ? wasmKeygenFromSeed(ex, d, z) : pureKeygenFromSeed(d, z)
}

export function mlKem768Keygen(): { ek: Uint8Array; dk: Uint8Array; seed: Uint8Array } {
  const seed = new Uint8Array(64)
  globalThis.crypto.getRandomValues(seed)
  const { ek, dk } = mlKem768KeygenFromSeed(seed.subarray(0, 32), seed.subarray(32, 64))
  return { ek, dk, seed }
}

export function mlKem768Encaps(
  ek: Uint8Array,
  m?: Uint8Array,
): { ct: Uint8Array; ss: Uint8Array } {
  if (ek.length !== ML_KEM_768_EK_BYTES) throw new Error('invalid ML-KEM-768 encapsulation key length')
  const randomness = m ?? randomBytes32()
  if (randomness.length !== ML_KEM_768_SEED_BYTES) throw new Error('ML-KEM-768 encapsulation seed must be 32 bytes')
  try {
    const ex = getWasmExportsSync()
    return ex ? wasmEncapsDeterministic(ex, ek, randomness) : pureEncapsDeterministic(ek, randomness)
  } finally {
    if (!m) randomness.fill(0)
  }
}

export function mlKem768Decaps(dk: Uint8Array, ct: Uint8Array): Uint8Array {
  if (dk.length !== ML_KEM_768_DK_BYTES || ct.length !== ML_KEM_768_CT_BYTES) {
    throw new Error('invalid ML-KEM-768 key or ciphertext length')
  }
  const ex = getWasmExportsSync()
  return ex ? wasmDecaps(ex, dk, ct) : pureDecaps(dk, ct)
}

export function mlKem768DecapsFromSeed(seed64: Uint8Array, ct: Uint8Array): Uint8Array {
  if (seed64.length !== 64 || ct.length !== ML_KEM_768_CT_BYTES) {
    throw new Error('invalid ML-KEM-768 seed or ciphertext length')
  }
  const ex = getWasmExportsSync()
  if (ex) return wasmDecapsFromSeed(ex, seed64.subarray(0, 32), seed64.subarray(32, 64), ct)
  const { dk } = pureKeygenFromSeed(seed64.subarray(0, 32), seed64.subarray(32, 64))
  try {
    return pureDecaps(dk, ct)
  } finally {
    dk.fill(0)
  }
}
