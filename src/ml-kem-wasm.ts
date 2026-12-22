import { ML_KEM_768_WASM_BASE64 } from './ml-kem-wasm-bytes.js'
import {
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_DK_BYTES,
  ML_KEM_768_EK_BYTES,
  ML_KEM_768_SS_BYTES,
} from './ml-kem-768-pure.js'

interface WasmMemoryLike {
  buffer: ArrayBuffer
}

interface WasmInstanceLike {
  exports: Record<string, unknown>
}

interface WasmNamespaceLike {
  Memory: new (...args: never[]) => WasmMemoryLike
  Module: new (bytes: Uint8Array) => unknown
  Instance: new (mod: unknown) => WasmInstanceLike
  instantiate(bytes: Uint8Array): Promise<{ instance: WasmInstanceLike }>
}

interface WasmExports {
  memory: WasmMemoryLike
  scratch_ptr(): number
  ml_kem_768_check_ek(): number
  ml_kem_768_keygen(): number
  ml_kem_768_encaps(): number
  ml_kem_768_decaps(): number
  ml_kem_768_decaps_from_seed(): number
}

let cached: WasmExports | null = null
let initAttempted = false
let initPromise: Promise<boolean> | null = null

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function wasmGlobal(): WasmNamespaceLike | undefined {
  return (globalThis as { WebAssembly?: WasmNamespaceLike }).WebAssembly
}

function asExports(instance: WasmInstanceLike, wa: WasmNamespaceLike): WasmExports | null {
  const ex = instance.exports as Partial<WasmExports>
  if (
    ex.memory instanceof wa.Memory &&
    typeof ex.scratch_ptr === 'function' &&
    typeof ex.ml_kem_768_check_ek === 'function' &&
    typeof ex.ml_kem_768_keygen === 'function' &&
    typeof ex.ml_kem_768_encaps === 'function' &&
    typeof ex.ml_kem_768_decaps === 'function' &&
    typeof ex.ml_kem_768_decaps_from_seed === 'function'
  ) {
    return ex as WasmExports
  }
  return null
}

/**
 * Synchronously instantiate the embedded no_std Rust WASM module when permitted
 * (Node, Electron, workers, and Chromium/Firefox).
 * Returns null in Safari main-thread or strict non-WASM CSP environments.
 */
export function getWasmExportsSync(): WasmExports | null {
  if (cached) return cached
  if (initAttempted) return null
  initAttempted = true
  try {
    const wa = wasmGlobal()
    if (!wa) return null
    const bytes = decodeBase64(ML_KEM_768_WASM_BASE64)
    const mod = new wa.Module(bytes)
    cached = asExports(new wa.Instance(mod), wa)
  } catch {
    cached = null
  }
  return cached
}

/**
 * Asynchronously instantiate the embedded no_std Rust WASM module (safe on Safari
 * main thread where synchronous WebAssembly.Module is disallowed).
 * Resolves to false (never throws) when CSP disables `wasm-unsafe-eval`.
 */
export function initMlKemWasm(): Promise<boolean> {
  if (cached) return Promise.resolve(true)
  if (initPromise) return initPromise
  initPromise = (async () => {
    try {
      const wa = wasmGlobal()
      if (!wa) {
        initAttempted = true
        return false
      }
      const bytes = decodeBase64(ML_KEM_768_WASM_BASE64)
      const { instance } = await wa.instantiate(bytes)
      cached = asExports(instance, wa)
      initAttempted = true
      return cached !== null
    } catch {
      initAttempted = true
      cached = null
      return false
    }
  })()
  return initPromise
}

export function wasmLoaded(): boolean {
  return cached !== null
}

function scratch(ex: WasmExports): Uint8Array {
  const ptr = ex.scratch_ptr()
  return new Uint8Array(ex.memory.buffer, ptr, 4736)
}

export function wasmCheckEk(ex: WasmExports, ek: Uint8Array): boolean {
  const buf = scratch(ex)
  buf.set(ek, 64)
  return ex.ml_kem_768_check_ek() === 0
}

export function wasmKeygenFromSeed(
  ex: WasmExports,
  d: Uint8Array,
  z: Uint8Array,
): { ek: Uint8Array; dk: Uint8Array } {
  const buf = scratch(ex)
  buf.set(d, 0)
  buf.set(z, 32)
  const rc = ex.ml_kem_768_keygen()
  if (rc !== 0) throw new Error('WASM ML-KEM-768 keygen failed')
  const ek = buf.slice(64, 64 + ML_KEM_768_EK_BYTES)
  const dk = buf.slice(1248, 1248 + ML_KEM_768_DK_BYTES)
  buf.fill(0, 1248, 1248 + ML_KEM_768_DK_BYTES)
  return { ek, dk }
}

export function wasmEncapsDeterministic(
  ex: WasmExports,
  ek: Uint8Array,
  m: Uint8Array,
): { ct: Uint8Array; ss: Uint8Array } {
  const buf = scratch(ex)
  buf.set(m, 0)
  buf.set(ek, 64)
  const rc = ex.ml_kem_768_encaps()
  if (rc !== 0) throw new Error('invalid ML-KEM-768 encapsulation key')
  const ss = buf.slice(32, 32 + ML_KEM_768_SS_BYTES)
  const ct = buf.slice(3648, 3648 + ML_KEM_768_CT_BYTES)
  buf.fill(0, 32, 64)
  return { ct, ss }
}

export function wasmDecaps(ex: WasmExports, dk: Uint8Array, ct: Uint8Array): Uint8Array {
  const buf = scratch(ex)
  buf.set(dk, 1248)
  buf.set(ct, 3648)
  const rc = ex.ml_kem_768_decaps()
  if (rc !== 0) throw new Error('invalid ML-KEM-768 decapsulation key')
  const ss = buf.slice(32, 32 + ML_KEM_768_SS_BYTES)
  buf.fill(0, 32, 64)
  return ss
}

export function wasmDecapsFromSeed(
  ex: WasmExports,
  d: Uint8Array,
  z: Uint8Array,
  ct: Uint8Array,
): Uint8Array {
  const buf = scratch(ex)
  buf.set(d, 0)
  buf.set(z, 32)
  buf.set(ct, 3648)
  const rc = ex.ml_kem_768_decaps_from_seed()
  if (rc !== 0) throw new Error('ML-KEM-768 decapsFromSeed failed')
  const ss = buf.slice(32, 32 + ML_KEM_768_SS_BYTES)
  buf.fill(0, 32, 64)
  return ss
}
