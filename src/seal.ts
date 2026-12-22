import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha2'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { schnorr } from '@noble/curves/secp256k1.js'
import { base64urlnopad } from '@scure/base'
import { nip44 } from 'nostr-tools'
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import { hexEquals, normaliseHex } from './hex.js'
import {
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_EK_BYTES,
  mlKem768CheckEk,
  mlKem768DecapsFromSeed,
  mlKem768Encaps,
  mlKem768Keygen,
  mlKem768KeygenFromSeed,
} from './ml-kem-768.js'
import type { DeviceCredential } from './types.js'

/**
 * Seal keys: how a device heals after its key is copied, and how Phase 4
 * adds post-quantum confidentiality against harvest-now-decrypt-later.
 *
 * A device key signs, and classical rekey copies and epoch grants were sealed
 * to it alone. Rotating a receiving key signed by the device key would heal
 * nothing: the thief holds that key and signs their own rotation.
 *
 * So the receiving keys ride in/under the device credential (kind 20460),
 * which the participant signs:
 * - `["seal", <x-only secp256k1 pubkey>]` for classical post-compromise healing
 * - `["pqseal", <sha256 commitment to ML-KEM-768 ek>]` binding the device's
 *   full 1,184-byte ML-KEM-768 encapsulation key carried inside the encrypted
 *   roster (or inside an authenticated epoch request).
 *
 * Hybrid sealing combines classical secp256k1 ECDH with ML-KEM-768 via HKDF-SHA256
 * (`pq1.<b64u(ct)>.<nip44>`), so security holds as long as EITHER secp256k1 OR
 * ML-KEM-768 remains unbroken.
 */

/** The credential tag that names a device's classical seal key. */
export const SEAL_TAG = 'seal'

/** The credential tag that commits to a device's ML-KEM-768 seal key. */
export const PQ_SEAL_TAG = 'pqseal'

/** Domain prefix for `pqseal` tag commitments (`sha256(info + ":" || ek)`). */
export const PQ_SEAL_COMMITMENT_INFO = 'kithmoot/v1/pq-seal-mlkem768'

/** HKDF label & salt prefix for hybrid secp256k1 + ML-KEM-768 seal keys. */
export const HYBRID_SEAL_INFO = 'kithmoot/v1/hybrid-seal-mlkem768'

/** Wire prefix for hybrid PQ-sealed ciphertexts (`pq1.<ct>.<nip44>`). */
export const PQ_SEAL_PREFIX = 'pq1.'

const HEX64 = /^[0-9a-f]{64}$/i
const utf8 = new TextEncoder()

/** True for an x-only secp256k1 public key: 32-byte hex that lifts to a
 *  point on the curve, so NIP-44 can agree a key with it. */
export function isSealPubkey(value: unknown): value is string {
  if (typeof value !== 'string' || !HEX64.test(value)) return false
  try {
    schnorr.utils.lift_x(BigInt(`0x${value}`))
    return true
  } catch {
    return false
  }
}

/** True for a 32-byte hex `pqseal` commitment. */
export function isPqSealCommitment(value: unknown): value is string {
  return typeof value === 'string' && HEX64.test(value)
}

export interface SealKey {
  secretKey: Uint8Array
  /** x-only, lower-case hex: what `createDeviceCredential({ seal })` takes. */
  pubkey: string
}

/** A fresh classical seal key, for the next credential this device asks for. */
export function generateSealKey(): SealKey {
  const secretKey = generateSecretKey()
  return { secretKey, pubkey: getPublicKey(secretKey) }
}

export interface PqSealKey {
  /** 64-byte FIPS 203 ML-KEM-768 `(d || z)` seed. */
  seed: Uint8Array
  /** 1,184-byte ML-KEM-768 encapsulation key. */
  ek: Uint8Array
  /** Unpadded base64url encoding of `ek` (1,579 characters). */
  ekBase64: string
  /** 64-char lower-case hex SHA-256 commitment placed in `["pqseal", commitment]`. */
  commitment: string
}

/** Compute `sha256` of `PQ_SEAL_COMMITMENT_INFO || ":" || ek` for a valid ML-KEM-768 `ek`. */
export function pqSealCommitment(ek: Uint8Array): string {
  if (!mlKem768CheckEk(ek)) throw new Error('invalid ML-KEM-768 encapsulation key')
  const prefix = utf8.encode(`${PQ_SEAL_COMMITMENT_INFO}:`)
  const input = new Uint8Array(prefix.length + ek.length)
  input.set(prefix, 0)
  input.set(ek, prefix.length)
  return bytesToHex(sha256(input))
}

/** Derive a `PqSealKey` deterministically from a 64-byte `(d || z)` seed. */
export function pqSealFromSeed(seed: Uint8Array): PqSealKey {
  if (seed.length !== 64) throw new Error('ML-KEM-768 seed must be 64 bytes')
  const { ek, dk } = mlKem768KeygenFromSeed(seed.subarray(0, 32), seed.subarray(32, 64))
  dk.fill(0)
  return {
    seed: seed.slice(),
    ek,
    ekBase64: base64urlnopad.encode(ek),
    commitment: pqSealCommitment(ek),
  }
}

/** Mint a fresh ML-KEM-768 seal keypair for the next credential renewal. */
export function generatePqSealKey(): PqSealKey {
  const { ek, dk, seed } = mlKem768Keygen()
  dk.fill(0)
  return {
    seed,
    ek,
    ekBase64: base64urlnopad.encode(ek),
    commitment: pqSealCommitment(ek),
  }
}

/** Decode and validate an ML-KEM-768 encapsulation key (1,184 raw bytes or canonical
 *  unpadded base64url string). Returns undefined if malformed or non-canonical. */
export function parsePqSealEk(raw: unknown): Uint8Array | undefined {
  try {
    if (raw instanceof Uint8Array) {
      return mlKem768CheckEk(raw) ? raw.slice() : undefined
    }
    if (typeof raw !== 'string' || raw.length !== 1579) return undefined
    const bytes = base64urlnopad.decode(raw)
    if (bytes.length !== ML_KEM_768_EK_BYTES) return undefined
    if (base64urlnopad.encode(bytes) !== raw) return undefined
    return mlKem768CheckEk(bytes) ? bytes : undefined
  } catch {
    return undefined
  }
}

/**
 * The classical seal key a credential names. Undefined when it names none, and null
 * when its `seal` tags are unusable: more than one, or one that is not a
 * point on the curve.
 */
export function credentialSeal(credential: DeviceCredential): string | undefined | null {
  const tags = credential.tags.filter((t) => t[0] === SEAL_TAG)
  if (tags.length === 0) return undefined
  if (tags.length > 1) return null
  const value = tags[0]![1]
  return isSealPubkey(value) ? normaliseHex(value) : null
}

/**
 * The `pqseal` commitment a credential names. Undefined when absent, and null
 * when duplicated or malformed.
 */
export function credentialPqSeal(credential: DeviceCredential): string | undefined | null {
  const tags = credential.tags.filter((t) => t[0] === PQ_SEAL_TAG)
  if (tags.length === 0) return undefined
  if (tags.length > 1) return null
  const value = tags[0]![1]
  return isPqSealCommitment(value) ? normaliseHex(value) : null
}

/**
 * Validate a supplied `pqEk` against an optional `DeviceCredential`.
 * - When `credential` is supplied and `allowUncommitted` is false (default):
 *   requires `credential` to carry a valid `pqseal` tag matching `pqSealCommitment(ek)`.
 * - When `credential` is undefined, or has no `pqseal` tag with `allowUncommitted: true`:
 *   validates `ek` itself and returns it (if `credential` carries a `pqseal` tag,
 *   the tag MUST still match!).
 */
export function verifiedPqSealEk(
  pqEk: Uint8Array | string | undefined,
  credential?: DeviceCredential,
  opts: { allowUncommitted?: boolean } = {},
): Uint8Array | undefined {
  if (pqEk === undefined) return undefined
  const ek = parsePqSealEk(pqEk)
  if (!ek) return undefined
  if (!credential) return ek
  const tag = credentialPqSeal(credential)
  if (tag === null) return undefined
  if (tag === undefined) return opts.allowUncommitted ? ek : undefined
  return hexEquals(pqSealCommitment(ek), tag) ? ek : undefined
}

/**
 * Where to seal something for `device`: the classical seal key `credential` names, or
 * the device key when it names none, or is not this device's.
 */
export function sealTarget(device: string, credential?: DeviceCredential): string {
  const to = normaliseHex(device)
  if (!credential) return to
  const named = credential.tags.find((t) => t[0] === 'device')?.[1]
  if (named === undefined || !hexEquals(named, to)) return to
  return credentialSeal(credential) ?? to
}

/**
 * The tag on a rekey (kind 1462/1466) or an authority's grant (kind 20469) that
 * names the one-time key it was sealed from.
 */
export const SENDER_TAG = 'from'

/**
 * Who sealed the copies in `event`: the key its single `from` tag names, or
 * its signer when it carries none.
 */
export function sealSender(event: { pubkey: string; tags: string[][] }): string | null {
  const tags = event.tags.filter((t) => t[0] === SENDER_TAG)
  if (tags.length === 0) return normaliseHex(event.pubkey)
  if (tags.length > 1) return null
  const value = tags[0]![1]
  return isSealPubkey(value) ? normaliseHex(value) : null
}

/**
 * Derive the 32-byte hybrid NIP-44 conversation key combining secp256k1 ECDH
 * and an ML-KEM-768 shared secret via HKDF-SHA256 bound to both public keys
 * and the KEM ciphertext.
 */
export function hybridConversationKey(
  secpSk: Uint8Array,
  peerSecpPkHex: string,
  targetPqEk: Uint8Array,
  kemCt: Uint8Array,
  kemSs: Uint8Array,
): Uint8Array {
  const ecdh = nip44.v2.utils.getConversationKey(secpSk, normaliseHex(peerSecpPkHex))
  const label = utf8.encode(HYBRID_SEAL_INFO)
  const localPk = hexToBytes(getPublicKey(secpSk))
  const peerPk = hexToBytes(normaliseHex(peerSecpPkHex))
  const saltInput = new Uint8Array(label.length + 32 + 32 + targetPqEk.length + kemCt.length)
  let off = 0
  saltInput.set(label, off); off += label.length
  saltInput.set(localPk, off); off += 32
  saltInput.set(peerPk, off); off += 32
  saltInput.set(targetPqEk, off); off += targetPqEk.length
  saltInput.set(kemCt, off)
  const salt = sha256(saltInput)
  const ikm = new Uint8Array(kemSs.length + ecdh.length)
  ikm.set(kemSs, 0)
  ikm.set(ecdh, kemSs.length)
  try {
    return hkdf(sha256, ikm, salt, label, 32)
  } finally {
    ecdh.fill(0)
    ikm.fill(0)
  }
}

/**
 * Derive the hybrid conversation key on the *receiving* side (`localSecpSk` +
 * `senderSecpPkHex`), preserving the exact `salt = sha256(label || senderPk || targetPk || ek || ct)`
 * transcript regardless of which party is encapsulating vs decapsulating.
 */
function hybridReceiveConversationKey(
  localSecpSk: Uint8Array,
  senderSecpPkHex: string,
  targetPqEk: Uint8Array,
  kemCt: Uint8Array,
  kemSs: Uint8Array,
): Uint8Array {
  const ecdh = nip44.v2.utils.getConversationKey(localSecpSk, normaliseHex(senderSecpPkHex))
  const label = utf8.encode(HYBRID_SEAL_INFO)
  const senderPk = hexToBytes(normaliseHex(senderSecpPkHex))
  const targetPk = hexToBytes(getPublicKey(localSecpSk))
  const saltInput = new Uint8Array(label.length + 32 + 32 + targetPqEk.length + kemCt.length)
  let off = 0
  saltInput.set(label, off); off += label.length
  saltInput.set(senderPk, off); off += 32
  saltInput.set(targetPk, off); off += 32
  saltInput.set(targetPqEk, off); off += targetPqEk.length
  saltInput.set(kemCt, off)
  const salt = sha256(saltInput)
  const ikm = new Uint8Array(kemSs.length + ecdh.length)
  ikm.set(kemSs, 0)
  ikm.set(ecdh, kemSs.length)
  try {
    return hkdf(sha256, ikm, salt, label, 32)
  } finally {
    ecdh.fill(0)
    ikm.fill(0)
  }
}

/** Hybrid-seal `plaintext` to `(targetSecp, targetPqEk)` as `"pq1.<b64u(ct)>.<nip44>"`. */
export function hybridSealTo(
  plaintext: string,
  senderSk: Uint8Array,
  targetSecpPkHex: string,
  targetPqEk: Uint8Array,
): string {
  const ek = parsePqSealEk(targetPqEk)
  if (!ek) throw new Error('invalid ML-KEM-768 encapsulation key')
  const { ct, ss } = mlKem768Encaps(ek)
  let key: Uint8Array | undefined
  try {
    key = hybridConversationKey(senderSk, targetSecpPkHex, ek, ct, ss)
    return `${PQ_SEAL_PREFIX}${base64urlnopad.encode(ct)}.${nip44.v2.encrypt(plaintext, key)}`
  } finally {
    ss.fill(0)
    key?.fill(0)
  }
}

export interface PqSealDecryptKey {
  /** 64-byte ML-KEM-768 `(d || z)` seed. */
  pqSeed: Uint8Array
  /** Optional paired classical seal secret key (falls back to `deviceSk` when omitted). */
  sealSk?: Uint8Array
  /** Optional precomputed `ek` (1,184 bytes) to avoid re-deriving `ek` on each open. */
  pqEk?: Uint8Array
}

/** Open a `"pq1.<b64u(ct)>.<nip44>"` hybrid-sealed ciphertext. Never falls back to classical. */
export function openHybridSealed(
  ciphertext: string,
  sender: string,
  deviceSk: Uint8Array,
  pqSealKeys: readonly PqSealDecryptKey[],
  fallbackSealSks: readonly Uint8Array[] = [],
): string {
  if (!ciphertext.startsWith(PQ_SEAL_PREFIX)) throw new Error('not a hybrid PQ seal ciphertext')
  const rest = ciphertext.slice(PQ_SEAL_PREFIX.length)
  const dot = rest.indexOf('.')
  if (dot <= 0 || rest.indexOf('.', dot + 1) !== -1) throw new Error('malformed hybrid PQ seal ciphertext')
  const ctB64 = rest.slice(0, dot)
  const nip44Body = rest.slice(dot + 1)
  if (!nip44Body) throw new Error('malformed hybrid PQ seal ciphertext')
  const ct = base64urlnopad.decode(ctB64)
  if (ct.length !== ML_KEM_768_CT_BYTES || base64urlnopad.encode(ct) !== ctB64) {
    throw new Error('malformed ML-KEM-768 ciphertext')
  }

  for (const entry of pqSealKeys) {
    if (entry.pqSeed.length !== 64) continue
    let ss: Uint8Array | undefined
    try {
      const targetEk = entry.pqEk && entry.pqEk.length === ML_KEM_768_EK_BYTES
        ? entry.pqEk
        : pqSealFromSeed(entry.pqSeed).ek
      ss = mlKem768DecapsFromSeed(entry.pqSeed, ct)
      const candidates = entry.sealSk !== undefined ? [entry.sealSk] : [...fallbackSealSks, deviceSk]
      for (const secpSk of candidates) {
        let key: Uint8Array | undefined
        try {
          key = hybridReceiveConversationKey(secpSk, sender, targetEk, ct, ss)
          return nip44.v2.decrypt(nip44Body, key)
        } catch {
          // Try next classical key candidate.
        } finally {
          key?.fill(0)
        }
      }
    } catch {
      // Try next paired seal key.
    } finally {
      ss?.fill(0)
    }
  }
  throw new Error('could not open hybrid PQ seal ciphertext')
}

export interface SealToOptions {
  /** Verified or candidate ML-KEM-768 encapsulation key for the target device. */
  pqSeal?: Uint8Array | string
  /** Allow using `pqSeal` when `credential` carries no `pqseal` tag (e.g.
   *  an authenticated epoch request before credential renewal). Still enforces
   *  exact match if `credential` DOES carry a `pqseal` tag. */
  allowUncommittedPq?: boolean
}

/** Seal `plaintext` from `senderSk` to `device`, upgrading to hybrid ML-KEM-768 + secp256k1
 *  when a valid `pqSeal` is supplied (and matches `credential`'s `pqseal` tag when bound). */
export function sealTo(
  plaintext: string,
  senderSk: Uint8Array,
  device: string,
  credential?: DeviceCredential,
  pq?: SealToOptions,
): string {
  const target = sealTarget(device, credential)
  const pqEk = verifiedPqSealEk(pq?.pqSeal, credential, { allowUncommitted: pq?.allowUncommittedPq })
  if (pqEk) return hybridSealTo(plaintext, senderSk, target, pqEk)
  return nip44.v2.encrypt(plaintext, nip44.v2.utils.getConversationKey(senderSk, target))
}

/**
 * Open something sealed to this device by `sender`:
 * - If `ciphertext` starts with `"pq1."`, strictly opens via `openHybridSealed` (zero classical fallback).
 * - Otherwise opens classically under each seal key in turn, then under the device key.
 */
export function openSealed(
  ciphertext: string,
  sender: string,
  deviceSk: Uint8Array,
  sealSks: readonly Uint8Array[] = [],
  pqSealKeys: readonly PqSealDecryptKey[] = [],
): string {
  if (ciphertext.startsWith(PQ_SEAL_PREFIX)) {
    return openHybridSealed(ciphertext, sender, deviceSk, pqSealKeys, sealSks)
  }
  for (const sk of sealSks) {
    try {
      return nip44.v2.decrypt(ciphertext, nip44.v2.utils.getConversationKey(sk, sender))
    } catch {
      // Not this one: try the next, then the device key.
    }
  }
  return nip44.v2.decrypt(ciphertext, nip44.v2.utils.getConversationKey(deviceSk, sender))
}

function expirationOf(credential: DeviceCredential): number {
  const raw = credential.tags.find((t) => t[0] === 'expiration')?.[1]
  const at = raw === undefined ? NaN : Number(raw)
  return Number.isFinite(at) ? at : -Infinity
}

/**
 * The newer of two credentials: the later expiry, then the later
 * `created_at`. Ties keep `a`.
 */
export function newerCredential(a: DeviceCredential, b: DeviceCredential): DeviceCredential {
  const ea = expirationOf(a)
  const eb = expirationOf(b)
  if (eb !== ea) return eb > ea ? b : a
  return b.created_at > a.created_at ? b : a
}

/** Every wire-format literal this module owns, frozen for `src/labels.test.ts`. */
export const SEAL_LABELS = [
  'kithmoot/v1/pq-seal-mlkem768',
  'kithmoot/v1/hybrid-seal-mlkem768',
] as const
