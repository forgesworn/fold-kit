import type { ExpirationDeadline } from './expiration.js'
import { hkdf } from '@noble/hashes/hkdf'
import { hmac } from '@noble/hashes/hmac'
import { sha256 } from '@noble/hashes/sha2'
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils'
import { schnorr } from '@noble/curves/secp256k1.js'
import { base64urlnopad } from '@scure/base'
import { nip44 } from 'nostr-tools'
import { finalizeEvent, generateSecretKey, getPublicKey, type Event } from 'nostr-tools/pure'
import { hexEquals, normaliseHex } from './hex.js'
import { KINDS, REKEY_SHARD_KIND } from './kinds.js'
import { deriveRoom } from './room.js'
import { verifyDeviceCredential } from './credential.js'
import { evaluateAccess } from './access.js'
import { verifyEventUncached } from './verify.js'
import {
  SENDER_TAG,
  generatePqSealKey,
  newerCredential,
  openSealed,
  parsePqSealEk,
  pqSealFromSeed,
  sealSender,
  sealTo,
  type PqSealDecryptKey,
} from './seal.js'
import { withExpiration } from './expiration.js'
import { epochCommitment } from './epoch-commit.js'
import type { RelayTransport } from './transport.js'
import type { DeviceCredential, KindredProof, RoomPolicy } from './types.js'
import type { MemberEpochSource } from './member-epoch.js'
import { DEFAULT_REPLY_DELAY_MS, REFUSE_AGAIN_AFTER_SECONDS, RefusalLimiter, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'

/**
 * Room epochs: how a member is removed.
 *
 * A room's traffic key is derived from its secret, and everybody who was
 * ever admitted holds it. Link rotation retires the rendezvous and nothing
 * else: a departed collaborator, or a leaked agent key, reads the room for
 * as long as the room lives. The only thing that ends that is a new key
 * that the departed party is not given, and that is an epoch.
 *
 * Epoch 0 is the room as it has always been: the id and key `deriveRoom`
 * produces from the secret in the link, byte for byte. Every later epoch is
 * a fresh 32-byte secret from which its own id and key are derived, under
 * info strings that name the epoch number. The roster, the chat and its
 * channels, the descriptor and the media keys all move to the new epoch's
 * id and key together; the *room id* - what a credential binds to, what a
 * signal names, what a forwarder is given - does not move, because it is
 * the room's identity rather than its key.
 *
 * The move is announced by a rekey event: durable, addressed by the public
 * room id, numbered in a tag, signed by the room's authority (the root
 * inviter pinned in the link), and carrying the new secret sealed to each
 * remaining device. Its body is encrypted to the epoch being left, so a
 * member at that epoch reads it and moves, and a relay reads nothing but a
 * number. A member that missed one asks the authority for the current
 * epoch, proving who it is with its device credential and that it was
 * admitted with a proof under the room key, and the authority answers
 * everybody except the removed.
 *
 * The admission proof is what keeps the desk from being a back door. The
 * room id and the authority's pubkey are public: both ride in the clear on
 * every rekey event. A device credential is self-issued by whichever
 * participant key signs it. So a request carrying only a credential proves
 * nothing a stranger reading the relay could not produce, and in an open
 * room the desk would hand that stranger the current epoch's secret, which
 * opens the roster and the chat. The epoch-0 room key is the one thing the
 * link hands out and nothing else does, so a MAC under a key derived from
 * it is proof of having been admitted, and the desk demands one.
 *
 * Copies are sealed to the *device* pubkey, not the participant's, because
 * the device key is the one every session holds in memory: a participant
 * key may live in a browser extension or a bunker that signs and does
 * nothing else, and the identity surface is deliberately a pubkey and one
 * `signEvent` (see `identity.ts`). The participant is what a rekey names -
 * the removed set, the refusal - and the device credential is how a device
 * proves which participant it speaks for when it asks.
 */

export const EPOCH_ID_INFO = 'kithmoot/v1/epoch-id'
export const EPOCH_KEY_INFO = 'kithmoot/v1/epoch-key'
const EPOCH_MAX_AGE_SECONDS = 90
const DEFAULT_TIMEOUT_MS = 30_000
const DEFAULT_RETRY_MS = 2_000
/** A room that has been rekeyed more times than this has a problem that is
 *  not this module's to solve. Bounds the tag a client will parse. */
export const MAX_EPOCH = 1_000_000
/**
 * HKDF info string for the key an epoch request's admission proof is made
 * under. Its own domain, like the media key's: a proof key that was the
 * room key would put the room key itself into a MAC on every request, and
 * a key that is only the epoch-request key opens nothing else if it leaks.
 */
export const EPOCH_REQUEST_KEY_INFO = 'kithmoot/v1/epoch-request-key'

/** One epoch of a room. Epoch 0's secret is the room secret itself. */
export interface RoomEpoch {
  epoch: number
  secret: Uint8Array
}

/** What the roster, chat and descriptor ride under in one epoch. */
export interface EpochKeys {
  epoch: number
  /** The `d` tag root. The room id in epoch 0. */
  id: string
  /** The cipher key. The room key in epoch 0. */
  key: Uint8Array
}

const HEX64 = /^[0-9a-f]{64}$/i

function require32(bytes: Uint8Array, what: string): void {
  if (bytes.length !== 32) throw new Error(`${what} must be 32 bytes`)
}

/** A participant list as a body carries it: lower-case, deduplicated and
 *  sorted, or undefined when the field is absent or is not a list of keys.
 *  Undefined is the safe reading, since it makes nobody known. */
export function readMemberList(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw) || !raw.every((p) => typeof p === 'string' && HEX64.test(p))) return undefined
  return [...new Set((raw as string[]).map(normaliseHex))].sort()
}

function requireHex32(value: string, what: string): string {
  if (!HEX64.test(value)) throw new Error(`${what} must be 32-byte hex`)
  return normaliseHex(value)
}

function requireEpochNumber(epoch: number): number {
  if (!Number.isSafeInteger(epoch) || epoch < 0 || epoch > MAX_EPOCH) throw new Error('epoch must be a small non-negative integer')
  return epoch
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** A fresh secret for the next epoch. */
export function generateEpochSecret(): Uint8Array {
  return randomBytes(32)
}

/**
 * The id and key a room's traffic rides under in `epoch`.
 *
 * Epoch 0 is exactly `deriveRoom(secret)`, so a room that has never been
 * rekeyed is byte-identical on the wire to one from before epochs existed.
 * Every later epoch expands its own secret under info strings that carry
 * the epoch number, so the same secret at two numbers - which a correct
 * authority never produces - would still derive two different keys.
 */
export function deriveEpoch(epoch: RoomEpoch): EpochKeys {
  require32(epoch.secret, 'epoch secret')
  const n = requireEpochNumber(epoch.epoch)
  if (n === 0) {
    const { roomId, roomKey } = deriveRoom(epoch.secret)
    return { epoch: 0, id: roomId, key: roomKey }
  }
  return {
    epoch: n,
    id: hex(hkdf(sha256, epoch.secret, undefined, `${EPOCH_ID_INFO}/${n}`, 32)),
    key: hkdf(sha256, epoch.secret, undefined, `${EPOCH_KEY_INFO}/${n}`, 32),
  }
}

// ---------------------------------------------------------------------------
// The rekey event
// ---------------------------------------------------------------------------

interface SealedSecret {
  v: 1
  secret: string
}

interface RekeyBody {
  v: 1
  epoch: number
  removed: string[]
  by?: string
  closed?: true
  /** The closed room self-destructs. Written only beside `closed`, and not
   *  believed without it. */
  destruct?: true
  /** A turn of the key on the room's schedule: nobody was removed and the
   *  room stays open, so a client need not announce it. Never written
   *  beside a removal or a close, and not believed beside one. */
  scheduled?: true
  /** `epochCommitment(roomId, epoch, secret)`: lets a member hand this epoch
   *  on and the requester check it. Absent from a rekey written without it. */
  commit?: string
  /** The participants the authority knows to be in the room as it rekeys,
   *  removed ones excepted. A member desk hands an epoch on only to
   *  participants it knows once anyone has been removed (#207). Absent
   *  from a rekey written without it. */
  members?: string[]
  /** Device pubkey to a NIP-44 envelope, from the authority to that device,
   *  carrying the new secret. Inside the body, so who was kept is known
   *  only to the epoch being left. */
  keys: Record<string, string>
}

export interface EncodeRekeyOptions {
  roomId: string
  /** The room's authority: the root inviter key. Only it may rekey. */
  authoritySk: Uint8Array
  /** The epoch being left. Its key seals the body. */
  current: EpochKeys
  /** The epoch being entered. Must be `current.epoch + 1`. */
  next: RoomEpoch
  /** Devices to seal the new secret for. Everybody still in the room,
   *  except the removed participants' devices. A recipient given with its
   *  newest credential is sealed to that credential's seal key, when it
   *  names one; a bare device, to the device key (see `seal.ts`). The
   *  `keys` map is keyed by device either way. */
  recipients: ReadonlyArray<string | RekeyRecipient>
  /** Participants removed at this step. Empty on a rekey that only turns
   *  the key over. */
  removed: string[]
  /** The admin who asked, when one did. */
  by?: string
  /** True when the room is being closed: nobody is kept, and the event
   *  says so rather than leaving everybody to wonder. */
  closed?: boolean
  /** The room being closed self-destructs: every device deletes what it
   *  wrote and forgets the room. Inside the encrypted body. Refused
   *  without `closed`. Omitted, the event is byte-identical to before. */
  destruct?: boolean
  /** Mark this as a scheduled turn of the key rather than a removal, so
   *  clients can let it pass quietly. Refused with a removal or a close: a
   *  rekey that removes somebody is never quiet. Omitted, the event is
   *  byte-identical to before. */
  scheduled?: boolean
  /** Write the epoch commitment into the body, so any current member can
   *  bring a device that missed this rekey up to date (see
   *  `member-epoch.ts`). Omitted, the event is byte-identical to before. */
  commit?: boolean
  /** Every participant the authority knows to be in the room, not only the
   *  ones present now: a member who is offline as the room rekeys is still
   *  a member. Removed participants are dropped. Omitted, the event is
   *  byte-identical to before. */
  members?: string[]
  now: number
  /** A conference room's end, in unix seconds: the event carries it as a
   *  NIP-40 expiration (see `withExpiration`). Omit for a room with no end. */
  expiresAt?: ExpirationDeadline
  /** Seal the copies from a one-time key, named in a `from` tag and
   *  discarded once they are sealed, instead of from the authority's key.
   *  Readers from fold-kit 0.13.0 open either; an older reader opens no copy
   *  from a one-time key, so turn this on only once readers have shipped
   *  (docs/seal-key.md, "One-time senders"). Omitted, the event is
   *  byte-identical to before. */
  oneTimeSender?: boolean
}

/** A rekey recipient: a device, the newest credential the sender holds
 *  for it, and optionally its ML-KEM-768 encapsulation key. */
export interface RekeyRecipient {
  device: string
  credential?: DeviceCredential
  pqSeal?: Uint8Array | string
}

export interface RekeyShardBody {
  v: 1
  epoch: number
  rekey: string
  part: number
  keys: Record<string, string>
}

export interface RekeyShardNotice {
  epoch: number
  rekeyId: string
  part: number
  secret?: Uint8Array
  sealedMode?: 'pq-hybrid' | 'classical'
}

function memberListOf(members: readonly string[], removed: readonly string[]): string[] {
  const out = new Set(members.map((p) => requireHex32(p, 'member participant')))
  for (const p of removed) out.delete(normaliseHex(p))
  return [...out].sort()
}

/** The key a rekey or grant seals from: the authority's own, or, with
 *  `oneTimeSender`, a fresh one named in a `from` tag and zeroed once used. */
function oneTimeSenderOf(opts: { authoritySk: Uint8Array; oneTimeSender?: boolean }): { sk: Uint8Array; tags: string[][]; discard: () => void } {
  if (!opts.oneTimeSender) return { sk: opts.authoritySk, tags: [], discard: () => {} }
  const sk = generateSecretKey()
  return { sk, tags: [[SENDER_TAG, getPublicKey(sk)]], discard: () => sk.fill(0) }
}

/** Announce the next epoch. See the module comment for what this is. */
export function encodeRekeyEvent(opts: EncodeRekeyOptions): Event {
  require32(opts.authoritySk, 'authority secret key')
  require32(opts.next.secret, 'epoch secret')
  const roomId = requireHex32(opts.roomId, 'room id')
  const epoch = requireEpochNumber(opts.next.epoch)
  if (epoch !== opts.current.epoch + 1) throw new Error('a rekey moves the room forward by exactly one epoch')
  const removed = [...new Set(opts.removed.map((p) => requireHex32(p, 'removed participant')))].sort()
  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')
  if (opts.destruct && !opts.closed) throw new Error('only a closing rekey can self-destruct the room')
  const keys: Record<string, string> = {}
  const sealed: SealedSecret = { v: 1, secret: base64urlnopad.encode(opts.next.secret) }
  const plaintext = JSON.stringify(sealed)
  const sender = oneTimeSenderOf(opts)
  try {
    for (const raw of opts.closed ? [] : opts.recipients) {
      const recipient = typeof raw === 'string' ? { device: raw } : raw
      const device = requireHex32(recipient.device, 'recipient device')
      keys[device] = sealTo(plaintext, sender.sk, device, recipient.credential, recipient.pqSeal !== undefined ? { pqSeal: recipient.pqSeal } : undefined)
    }
  } finally {
    sender.discard()
  }
  const body: RekeyBody = {
    v: 1,
    epoch,
    removed,
    ...(opts.by !== undefined ? { by: requireHex32(opts.by, 'admin') } : {}),
    ...(opts.closed ? { closed: true } : {}),
    ...(opts.destruct ? { destruct: true } : {}),
    ...(opts.scheduled ? { scheduled: true } : {}),
    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),
    ...(opts.members !== undefined ? { members: memberListOf(opts.members, removed) } : {}),
    keys,
  }
  return finalizeEvent(
    {
      kind: KINDS.ROOM_REKEY,
      created_at: opts.now,
      tags: withExpiration([
        ['d', roomId],
        ['epoch', String(epoch)],
        ...sender.tags,
      ], opts.expiresAt),
      content: nip44.v2.encrypt(JSON.stringify(body), opts.current.key),
    },
    opts.authoritySk,
  )
}

const DEFAULT_REKEY_EVENT_BYTES = 64 * 1024
const shardUtf8 = new TextEncoder()

function rekeyEventFrameBytes(event: Event): number {
  return shardUtf8.encode(JSON.stringify(['EVENT', event])).length
}

function estimateNip44ContentLen(plaintextJson: string): number {
  const byteLen = shardUtf8.encode(plaintextJson).length
  if (byteLen < 1 || byteLen > 65_535) return Number.POSITIVE_INFINITY
  const padded = nip44.v2.utils.calcPaddedLen(byteLen)
  return Math.ceil((67 + padded) / 3) * 4
}

function estimateRekeyFrameBytes(
  kind: number,
  createdAt: number,
  tags: string[][],
  pubkey: string,
  bodyJson: string,
): number {
  const contentLen = estimateNip44ContentLen(bodyJson)
  if (!Number.isFinite(contentLen)) return Number.POSITIVE_INFINITY
  // NIP-44 output is strictly ASCII base64, so overhead + contentLen is exact UTF-8 bytes.
  const shell = shardUtf8.encode(
    JSON.stringify(['EVENT', { id: '0'.repeat(64), pubkey, created_at: createdAt, kind, tags, content: '', sig: '0'.repeat(128) }]),
  ).length
  return shell + contentLen
}

/**
 * Encode a rekey, automatically splitting overflow recipient seals across
 * `REKEY_SHARD_KIND` (1466) events when a single kind-1462 event would exceed
 * `maxBytes` (default 64 KiB). When all seals fit, returns `[primary]` byte-
 * identical to `encodeRekeyEvent`. When split, forces `commit: true` on the
 * primary event so every shard recipient verifies its recovered secret against
 * the authority-signed commitment.
 */
export function encodeRekeyEvents(opts: EncodeRekeyOptions & { maxBytes?: number }): Event[] {
  const maxBytes = opts.maxBytes ?? DEFAULT_REKEY_EVENT_BYTES
  if (opts.closed || opts.recipients.length === 0) {
    return [encodeRekeyEvent(opts)]
  }

  require32(opts.authoritySk, 'authority secret key')
  require32(opts.next.secret, 'epoch secret')
  const roomId = requireHex32(opts.roomId, 'room id')
  const epoch = requireEpochNumber(opts.next.epoch)
  if (epoch !== opts.current.epoch + 1) throw new Error('a rekey moves the room forward by exactly one epoch')
  const removed = [...new Set(opts.removed.map((p) => requireHex32(p, 'removed participant')))].sort()
  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')
  if (opts.destruct && !opts.closed) throw new Error('only a closing rekey can self-destruct the room')

  const authority = getPublicKey(opts.authoritySk)
  const sealed: SealedSecret = { v: 1, secret: base64urlnopad.encode(opts.next.secret) }
  const plaintext = JSON.stringify(sealed)
  const sender = oneTimeSenderOf(opts)
  const entries: Array<[string, string]> = []
  try {
    const seenDevices = new Set<string>()
    for (const raw of opts.recipients) {
      const recipient = typeof raw === 'string' ? { device: raw } : raw
      const device = requireHex32(recipient.device, 'recipient device')
      if (seenDevices.has(device)) continue
      seenDevices.add(device)
      entries.push([device, sealTo(plaintext, sender.sk, device, recipient.credential, recipient.pqSeal !== undefined ? { pqSeal: recipient.pqSeal } : undefined)])
    }
  } finally {
    sender.discard()
  }

  const primaryTags = withExpiration([
    ['d', roomId],
    ['epoch', String(epoch)],
    ...sender.tags,
  ], opts.expiresAt)

  const primaryBodyJson = (subset: ReadonlyArray<[string, string]>, forceCommit: boolean): string => {
    const keys: Record<string, string> = {}
    for (const [device, cipher] of subset) keys[device] = cipher
    const body: RekeyBody = {
      v: 1,
      epoch,
      removed,
      ...(opts.by !== undefined ? { by: requireHex32(opts.by, 'admin') } : {}),
      ...(opts.scheduled ? { scheduled: true } : {}),
      ...(forceCommit || opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),
      ...(opts.members !== undefined ? { members: memberListOf(opts.members, removed) } : {}),
      keys,
    }
    return JSON.stringify(body)
  }

  const signPrimary = (bodyJson: string): Event => finalizeEvent(
    {
      kind: KINDS.ROOM_REKEY,
      created_at: opts.now,
      tags: primaryTags,
      content: nip44.v2.encrypt(bodyJson, opts.current.key),
    },
    opts.authoritySk,
  )

  const singleBody = primaryBodyJson(entries, false)
  if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, singleBody) <= maxBytes) {
    return [signPrimary(singleBody)]
  }

  // Binary search the largest prefix of entries fitting in the primary event (with commit: true).
  const emptyBody = primaryBodyJson([], true)
  if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, emptyBody) > maxBytes) {
    return [signPrimary(singleBody)]
  }
  let lo = 0
  let hi = entries.length
  let bestPrimaryBody = emptyBody
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2)
    const cand = primaryBodyJson(entries.slice(0, mid), true)
    if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, cand) <= maxBytes) {
      lo = mid
      bestPrimaryBody = cand
    } else {
      hi = mid - 1
    }
  }
  const primary = signPrimary(bestPrimaryBody)
  if (rekeyEventFrameBytes(primary) > maxBytes) {
    // Safety net: should never trigger because estimate is exact.
    throw new Error('primary rekey exceeded maxBytes')
  }

  const out: Event[] = [primary]
  let idx = lo
  let part = 1
  while (idx < entries.length) {
    const shardTags = withExpiration([
      ['d', roomId],
      ['epoch', String(epoch)],
      ['e', primary.id],
      ['part', String(part)],
      ...sender.tags,
    ], opts.expiresAt)
    const shardBodyJson = (subset: ReadonlyArray<[string, string]>): string => {
      const keys: Record<string, string> = {}
      for (const [device, cipher] of subset) keys[device] = cipher
      const body: RekeyShardBody = { v: 1, epoch, rekey: primary.id, part, keys }
      return JSON.stringify(body)
    }

    let sLo = 1
    let sHi = entries.length - idx
    let bestShardBody = shardBodyJson(entries.slice(idx, idx + 1))
    if (estimateRekeyFrameBytes(REKEY_SHARD_KIND, opts.now, shardTags, authority, bestShardBody) > maxBytes) {
      throw new Error('single rekey recipient exceeds maxBytes')
    }
    while (sLo < sHi) {
      const mid = Math.ceil((sLo + sHi) / 2)
      const cand = shardBodyJson(entries.slice(idx, idx + mid))
      if (estimateRekeyFrameBytes(REKEY_SHARD_KIND, opts.now, shardTags, authority, cand) <= maxBytes) {
        sLo = mid
        bestShardBody = cand
      } else {
        sHi = mid - 1
      }
    }
    out.push(
      finalizeEvent(
        {
          kind: REKEY_SHARD_KIND,
          created_at: opts.now,
          tags: shardTags,
          content: nip44.v2.encrypt(bestShardBody, opts.current.key),
        },
        opts.authoritySk,
      ),
    )
    idx += sLo
    part += 1
  }
  return out
}

/** What a rekey says, once read. */
export interface RekeyNotice {
  epoch: number
  removed: string[]
  by?: string
  closed: boolean
  /** True when the closed room self-destructs. Absent unless `closed`:
   *  beside an open room the flag is not believed, and the rekey is read
   *  as if it were not there. */
  destruct?: true
  /** True for a scheduled turn of the key: nobody removed, the room still
   *  open. What lets a client move on without saying so. Absent when the
   *  body contradicts itself, so a removal is always announced. */
  scheduled?: true
  /** The new secret, when a copy was sealed for this device. Absent for a
   *  device that was removed, or that was not in the room when the
   *  authority rekeyed. */
  secret?: Uint8Array
  /** Whether this device's copy was opened with hybrid ML-KEM-768. Absent for classical NIP-44. */
  sealedMode?: 'pq-hybrid'
  /** The participants the authority listed as in the room. Absent from a
   *  rekey written without the list. */
  members?: string[]
  /** True for a current-state grant, whose removed list is cumulative.
   *  It synchronises this session; it does not describe a new removal. */
  catchUp?: true
  /** The authority's clock when it rekeyed, or receipt time for catch-up. */
  at: number
}

export interface PeekRekeyOptions {
  roomId: string
  /** The authority pubkey: the root inviter pinned in the link. */
  authority: string
}

/**
 * The epoch a rekey announces, checking everything that does not need a
 * key: kind, room, signer, signature and the epoch tag. What a client uses
 * to learn that the room is ahead of it before it can read why.
 */
export function peekRekeyEvent(event: Event, opts: PeekRekeyOptions): number | null {
  try {
    if (event.kind !== KINDS.ROOM_REKEY) return null
    if (!hexEquals(event.pubkey, opts.authority)) return null
    if (event.tags.find((t) => t[0] === 'd')?.[1]?.toLowerCase() !== normaliseHex(opts.roomId)) return null
    const tag = event.tags.find((t) => t[0] === 'epoch')?.[1]
    if (tag === undefined || !/^[1-9][0-9]{0,6}$/.test(tag)) return null
    const epoch = Number(tag)
    if (epoch > MAX_EPOCH) return null
    if (!verifyEventUncached(event)) return null
    return epoch
  } catch {
    return null
  }
}

export interface DecodeRekeyOptions extends PeekRekeyOptions {
  /** The epoch this device is at. A rekey is readable only from the epoch
   *  it leaves, and only accepted when it moves forward. */
  current: EpochKeys
  /** This device's key, to open its own copy. */
  deviceSk: Uint8Array
  /** The seal key secrets this device holds, newest first, tried before
   *  the device key (see `seal.ts`). */
  sealSks?: readonly Uint8Array[]
  /** Paired PQ + classical seal keys this device holds, newest first. */
  pqSealKeys?: readonly PqSealDecryptKey[]
}

/**
 * Read a rekey. Null for anything that does not check out, and for a rekey
 * this device cannot read from where it stands: one for an epoch it is
 * already past (a replay), or one sealed to an epoch it is not at.
 */
export function decodeRekeyEvent(event: Event, opts: DecodeRekeyOptions): RekeyNotice | null {
  try {
    const epoch = peekRekeyEvent(event, opts)
    if (epoch === null || epoch !== opts.current.epoch + 1) return null
    const body = JSON.parse(nip44.v2.decrypt(event.content, opts.current.key)) as Partial<RekeyBody>
    if (body.v !== 1 || body.epoch !== epoch) return null
    if (!Array.isArray(body.removed) || !body.removed.every((p) => typeof p === 'string' && HEX64.test(p))) return null
    if (typeof body.keys !== 'object' || body.keys === null) return null
    const notice: RekeyNotice = {
      epoch,
      removed: [...new Set(body.removed.map(normaliseHex))].sort(),
      closed: body.closed === true,
      at: event.created_at,
    }
    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)
    if (body.destruct === true && notice.closed) notice.destruct = true
    if (body.scheduled === true && notice.removed.length === 0 && !notice.closed) notice.scheduled = true
    const members = readMemberList(body.members)
    if (members) notice.members = members
    const device = getPublicKey(opts.deviceSk)
    const mine = Object.entries(body.keys).find(([to]) => hexEquals(to, device))?.[1]
    const sender = sealSender(event)
    if (typeof mine === 'string' && sender !== null) {
      // A copy none of this device's keys opens is no copy: sealed to a
      // seal key it has since erased, or one it never had. The rest of the
      // rekey still says who was removed, so it is read without the secret,
      // and the device asks for the epoch.
      try {
        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<SealedSecret>
        if (sealed.v === 1 && typeof sealed.secret === 'string') {
          const secret = base64urlnopad.decode(sealed.secret)
          if (secret.length === 32) {
            notice.secret = secret
            if (mine.startsWith('pq1.')) notice.sealedMode = 'pq-hybrid'
          }
        }
      } catch {
        // No secret, as above.
      }
    }
    return notice
  } catch {
    return null
  }
}

/** Extract the authority-signed `commit` from a primary kind-1462 rekey event,
 *  used to verify split kind-1466 shard secrets without altering `RekeyNotice`. */
export function readRekeyCommit(
  event: Event,
  opts: PeekRekeyOptions & { current: EpochKeys },
): string | undefined {
  try {
    const epoch = peekRekeyEvent(event, opts)
    if (epoch === null || epoch !== opts.current.epoch + 1) return undefined
    const body = JSON.parse(nip44.v2.decrypt(event.content, opts.current.key)) as Partial<RekeyBody>
    if (body.v !== 1 || body.epoch !== epoch) return undefined
    return typeof body.commit === 'string' && HEX64.test(body.commit) ? normaliseHex(body.commit) : undefined
  } catch {
    return undefined
  }
}

export interface DecodeRekeyShardOptions extends DecodeRekeyOptions {
  /** Primary kind-1462 rekey event id; when supplied, the shard's `e` tag and body must match. */
  primaryId?: string
  /** Authority-signed commitment from the primary kind-1462 rekey; when supplied, the opened secret MUST match. */
  expectedCommit?: string
}

/** Read a kind-1466 split-rekey shard event. Returns null on any validation failure. */
export function decodeRekeyShardEvent(event: Event, opts: DecodeRekeyShardOptions): RekeyShardNotice | null {
  try {
    if (event.kind !== REKEY_SHARD_KIND) return null
    if (!hexEquals(event.pubkey, opts.authority)) return null
    const roomId = requireHex32(opts.roomId, 'room id')
    if (event.tags.find((t) => t[0] === 'd')?.[1]?.toLowerCase() !== roomId) return null
    const epochTag = event.tags.find((t) => t[0] === 'epoch')?.[1]
    if (epochTag === undefined || !/^[1-9][0-9]{0,6}$/.test(epochTag)) return null
    const epoch = Number(epochTag)
    if (epoch > MAX_EPOCH || epoch !== opts.current.epoch + 1) return null
    const rekeyTag = event.tags.find((t) => t[0] === 'e')?.[1]
    if (rekeyTag === undefined || !HEX64.test(rekeyTag)) return null
    if (opts.primaryId !== undefined && !hexEquals(rekeyTag, opts.primaryId)) return null
    const partTag = event.tags.find((t) => t[0] === 'part')?.[1]
    if (partTag === undefined || !/^[1-9][0-9]{0,6}$/.test(partTag)) return null
    const part = Number(partTag)
    if (!verifyEventUncached(event)) return null

    const body = JSON.parse(nip44.v2.decrypt(event.content, opts.current.key)) as Partial<RekeyShardBody>
    if (
      body.v !== 1 ||
      body.epoch !== epoch ||
      typeof body.rekey !== 'string' ||
      !hexEquals(body.rekey, rekeyTag) ||
      body.part !== part ||
      typeof body.keys !== 'object' ||
      body.keys === null
    ) {
      return null
    }
    const out: RekeyShardNotice = { epoch, rekeyId: normaliseHex(rekeyTag), part }
    const device = getPublicKey(opts.deviceSk)
    const mine = Object.entries(body.keys).find(([to]) => hexEquals(to, device))?.[1]
    const sender = sealSender(event)
    if (typeof mine === 'string' && sender !== null) {
      try {
        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<SealedSecret>
        if (sealed.v === 1 && typeof sealed.secret === 'string') {
          const secret = base64urlnopad.decode(sealed.secret)
          if (secret.length === 32) {
            if (opts.expectedCommit !== undefined && !hexEquals(epochCommitment(roomId, epoch, secret), opts.expectedCommit)) {
              secret.fill(0)
              return null
            }
            out.secret = secret
            out.sealedMode = mine.startsWith('pq1.') ? 'pq-hybrid' : 'classical'
          }
        }
      } catch {
        // Not readable by this device's keys.
      }
    }
    return out
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------
// The history window
// ---------------------------------------------------------------------------

/** How long a member goes on reading an epoch the room has left: 30 days,
 *  as long as a chat log keeps a message. */
export const HISTORY_WINDOW_SECONDS = 30 * 86_400
/** The most left epochs a member goes on reading, and an authority's grant
 *  hands over, however many fall inside the window. A weekly schedule puts
 *  about five in it; removals are what push it higher. Not
 *  `MAX_MEMBER_EPOCH_CHAIN`, which bounds how far behind a member desk will
 *  bring somebody. */
export const MAX_HISTORY_EPOCHS = 16

/** An epoch the room has moved past, and when. */
export interface LeftEpoch extends RoomEpoch {
  /** When the room left it, in unix seconds: the `created_at` of the rekey
   *  out of it. */
  leftAt: number
}

/**
 * The left epochs still read at `now`: those left within
 * `HISTORY_WINDOW_SECONDS` (one left exactly that long ago is kept), newest
 * first, one per epoch number (the first given), at most
 * `MAX_HISTORY_EPOCHS`. Every client applies the same rule, so what an
 * authority hands over is what a member goes on reading. Pure, and never
 * throws: an entry with no usable number or time is dropped.
 */
export function epochsInWindow<T extends { epoch: number; leftAt: number }>(left: readonly T[], now: number): T[] {
  const since = now - HISTORY_WINDOW_SECONDS
  const usable = left.filter(
    (e) => typeof e === 'object' && e !== null && Number.isSafeInteger(e.epoch) && e.epoch >= 0 && Number.isFinite(e.leftAt) && e.leftAt >= since,
  )
  const seen = new Set<number>()
  const out: T[] = []
  for (const e of usable.sort((a, b) => b.epoch - a.epoch)) {
    if (seen.has(e.epoch)) continue
    seen.add(e.epoch)
    out.push(e)
    if (out.length === MAX_HISTORY_EPOCHS) break
  }
  return out
}

// ---------------------------------------------------------------------------
// Asking the authority for the current epoch
// ---------------------------------------------------------------------------

/**
 * The key an epoch request's admission proof is computed under: the epoch-0
 * room key, expanded under its own info string. Taken from the room key
 * rather than the room secret for the same reason the media key is: a
 * joined client holds the room key and need not keep the capability.
 */
export function deriveEpochRequestKey(roomKey: Uint8Array): Uint8Array {
  require32(roomKey, 'room key')
  return hkdf(sha256, roomKey, undefined, EPOCH_REQUEST_KEY_INFO, 32)
}

export interface EpochRequestAdmissionOptions {
  /** The epoch-0 room key: `deriveRoom(secret).roomKey`, never a later epoch's. */
  roomKey: Uint8Array
  roomId: string
  authority: string
  device: string
  /** The request event's `created_at`. */
  createdAt: number
}

/**
 * Prove, inside an epoch request, that the asking device was admitted to
 * the room.
 *
 * `HMAC-SHA256(deriveEpochRequestKey(roomKey), "kithmoot/v1/epoch-request:" +
 * roomId + ":" + authority + ":" + device + ":" + createdAt)`, as hex, with
 * the three identifiers in lower-case hex. Bound to the device and the
 * moment so that a proof lifted from one request is no use in another,
 * though the body it rides in is already sealed to the authority. Every
 * admitted device holds the epoch-0 room key, including one that has fallen
 * several epochs behind, which is exactly who asks; a removed member holds
 * it too, and is refused by name, not by this. What this refuses is the
 * stranger: somebody with the room id and the authority's pubkey off a
 * public rekey event, and no link.
 */
export function epochRequestAdmission(opts: EpochRequestAdmissionOptions): string {
  const roomId = requireHex32(opts.roomId, 'room id')
  const authority = requireHex32(opts.authority, 'authority pubkey')
  const device = requireHex32(opts.device, 'device pubkey')
  if (!Number.isSafeInteger(opts.createdAt) || opts.createdAt < 0) throw new Error('created_at must be a non-negative integer')
  const message = new TextEncoder().encode(`kithmoot/v1/epoch-request:${roomId}:${authority}:${device}:${opts.createdAt}`)
  return bytesToHex(hmac(sha256, deriveEpochRequestKey(opts.roomKey), message))
}

/** Equality that does not leak where two proofs first differ. */
function admissionEquals(presented: string, expected: string): boolean {
  const a = normaliseHex(presented)
  if (a.length !== expected.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ expected.charCodeAt(i)
  return diff === 0
}

interface EpochRequestBody {
  v: 1
  credential: DeviceCredential
  proof?: KindredProof
  /** `epochRequestAdmission` for this request. Required by every desk from
   *  the release that introduced it; a responder from before ignores it. */
  admission: string
  /** Optional base64url-encoded ML-KEM-768 encapsulation key for hybrid PQ grant sealing. */
  pq?: string
}

export interface EncodeEpochRequestOptions {
  roomId: string
  authority: string
  deviceSk: Uint8Array
  /** The epoch-0 room key, which proves this device was admitted. */
  roomKey: Uint8Array
  /** Proves which participant this device speaks for. */
  credential: DeviceCredential
  proof?: KindredProof
  /** Optional ML-KEM-768 encapsulation key (raw 1,184 bytes or base64url). */
  pqSeal?: Uint8Array | string
  now: number
  /** A conference room's end, in unix seconds: the event carries it as a
   *  NIP-40 expiration (see `withExpiration`). Omit for a room with no end. */
  expiresAt?: ExpirationDeadline
}

/** Ask the authority which epoch the room is at, and for its secret. */
export function encodeEpochRequest(opts: EncodeEpochRequestOptions): Event {
  require32(opts.deviceSk, 'device secret key')
  const roomId = requireHex32(opts.roomId, 'room id')
  const authority = requireHex32(opts.authority, 'authority pubkey')
  const admission = epochRequestAdmission({
    roomKey: opts.roomKey,
    roomId,
    authority,
    device: getPublicKey(opts.deviceSk),
    createdAt: opts.now,
  })
  const pqEk = opts.pqSeal !== undefined ? parsePqSealEk(opts.pqSeal) : undefined
  if (opts.pqSeal !== undefined && !pqEk) throw new Error('invalid ML-KEM-768 encapsulation key')
  const body: EpochRequestBody = {
    v: 1,
    credential: opts.credential,
    ...(opts.proof ? { proof: opts.proof } : {}),
    admission,
    ...(pqEk ? { pq: base64urlnopad.encode(pqEk) } : {}),
  }
  return finalizeEvent(
    {
      kind: KINDS.EPOCH_REQUEST,
      created_at: opts.now,
      tags: withExpiration([
        ['d', roomId],
        ['p', authority],
      ], opts.expiresAt),
      content: nip44.v2.encrypt(JSON.stringify(body), nip44.v2.utils.getConversationKey(opts.deviceSk, authority)),
    },
    opts.deviceSk,
  )
}

export interface DecodeEpochRequestOptions {
  roomId: string
  authoritySk: Uint8Array
  /** The epoch-0 room key the desk checks admission proofs against. */
  roomKey: Uint8Array
  now: number
  policy?: RoomPolicy
  /** Participants whose already-signed device credential may bridge a
   * pre-admission-proof client. Keep this narrow: a missing proof is never
   * accepted for an ordinary link holder. */
  legacyParticipants?: ReadonlySet<string>
  maxAgeSeconds?: number
}

export interface EpochRequest {
  device: string
  participant: string
  request: string
  pqSeal?: Uint8Array
}

/** Null for anything malformed, stale, misaddressed, from a device that
 *  cannot prove which participant it speaks for in this room, or from one
 *  that cannot prove it was admitted to the room at all. */
export function decodeEpochRequest(event: Event, opts: DecodeEpochRequestOptions): EpochRequest | null {
  const read = readEpochRequest(event, opts)
  return read && read.request
}

/** `decodeEpochRequest`, keeping the credential the request was made
 *  under: what the desk seals its answer by. */
function readEpochRequest(event: Event, opts: DecodeEpochRequestOptions): { request: EpochRequest; credential: DeviceCredential } | null {
  try {
    if (event.kind !== KINDS.EPOCH_REQUEST) return null
    if (!verifyEventUncached(event)) return null
    if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? EPOCH_MAX_AGE_SECONDS)) return null
    if (event.tags.find((t) => t[0] === 'd')?.[1]?.toLowerCase() !== normaliseHex(opts.roomId)) return null
    const authority = getPublicKey(opts.authoritySk)
    const addressed = event.tags.find((t) => t[0] === 'p')?.[1]
    if (addressed === undefined || !hexEquals(addressed, authority)) return null
    const body = JSON.parse(
      nip44.v2.decrypt(event.content, nip44.v2.utils.getConversationKey(opts.authoritySk, event.pubkey)),
    ) as Partial<EpochRequestBody>
    if (body.v !== 1 || typeof body.credential !== 'object' || body.credential === null) return null
    const verdict = verifyDeviceCredential(body.credential, { roomId: opts.roomId, now: opts.now })
    if (!verdict.ok) return null
    if (!hexEquals(verdict.device, event.pubkey)) return null
    // Admission before policy: a stranger with no room key is turned away
    // before anything about the room's tiers is consulted. A keeper may
    // bridge its named admins from the last desktop release: their signed
    // participant identity is configured out of band, while an arbitrary
    // holder of the public room id still gets no answer.
    if (typeof body.admission === 'string') {
      const expected = epochRequestAdmission({
        roomKey: opts.roomKey,
        roomId: opts.roomId,
        authority,
        device: verdict.device,
        createdAt: event.created_at,
      })
      if (!admissionEquals(body.admission, expected)) return null
    } else if (!opts.legacyParticipants?.has(verdict.participant)) return null
    if (opts.policy) {
      const proof = body.proof && typeof body.proof === 'object' ? body.proof : undefined
      if (!evaluateAccess(opts.policy, verdict.participant, proof, opts.now, opts.roomId).admitted) return null
    }
    let pqSeal: Uint8Array | undefined
    if (body.pq !== undefined) {
      pqSeal = parsePqSealEk(body.pq)
      if (!pqSeal) return null
    }
    return {
      request: { device: verdict.device, participant: verdict.participant, request: event.id, ...(pqSeal ? { pqSeal } : {}) },
      credential: body.credential,
    }
  } catch {
    return null
  }
}

/** How often a desk reports the same unknown participant while they keep
 *  asking: often enough that a missed "let them in?" comes back, rarely
 *  enough that it is not a nag. */
export const REPORT_UNKNOWN_EVERY_SECONDS = 60

/** Why the authority would not hand an epoch over. `unknown` is not final:
 *  the room has removed somebody, and does not yet know this participant,
 *  so it waits for a member to let them in (#207). */
export type EpochRefusal = 'removed' | 'closed' | 'unknown'

/** A left epoch as a grant carries it. */
interface PassedEpochBody {
  epoch: number
  /** base64url, like the grant's own secret. */
  secret: string
  /** `LeftEpoch.leftAt`. */
  left: number
}

interface EpochGrantBody {
  v: 1
  request: string
  epoch?: number
  secret?: string
  removed?: string[]
  members?: string[]
  /** The window's left epochs, oldest first. Absent when there are none. */
  passed?: PassedEpochBody[]
  refused?: EpochRefusal
}

export interface EncodeEpochGrantOptions {
  roomId: string
  authoritySk: Uint8Array
  device: string
  request: string
  now: number
  /** The current epoch. Omitted when refusing. */
  epoch?: RoomEpoch
  removed?: string[]
  /** The participants the authority knows, so the requester's own member
   *  desk knows them too. Omitted, the body is as before. */
  members?: string[]
  /**
   * The epochs the room has left that are still read (`epochsInWindow`),
   * so a newcomer, or a device back after missing several rekeys, reads
   * the last month and not only the current epoch. Each is after epoch 0,
   * whose secret is the room secret and is never handed over, and before
   * `epoch`; at most `MAX_HISTORY_EPOCHS`, each once. Omitted or empty,
   * the body is as before.
   */
  passed?: readonly LeftEpoch[]
  refused?: EpochRefusal
  /** The newest credential the authority holds for the device: the grant
   *  is sealed to its seal key when it names one (see `seal.ts`). */
  credential?: DeviceCredential
  /** Optional ML-KEM-768 encapsulation key for hybrid PQ grant sealing. */
  pqSeal?: Uint8Array | string
  /** Allow an uncommitted request-scoped `pqSeal` when `credential` carries no `pqseal` tag. */
  allowUncommittedPq?: boolean
  /** A conference room's end, in unix seconds: the event carries it as a
   *  NIP-40 expiration (see `withExpiration`). Omit for a room with no end. */
  expiresAt?: ExpirationDeadline
  /** Seal the copies from a one-time key, named in a `from` tag and
   *  discarded once they are sealed, instead of from the authority's key.
   *  Readers from fold-kit 0.13.0 open either; an older reader opens no copy
   *  from a one-time key, so turn this on only once readers have shipped
   *  (docs/seal-key.md, "One-time senders"). Omitted, the event is
   *  byte-identical to before. */
  oneTimeSender?: boolean
}

function passedListOf(passed: readonly LeftEpoch[], granted: number): PassedEpochBody[] {
  if (passed.length > MAX_HISTORY_EPOCHS) throw new Error(`a grant carries at most ${MAX_HISTORY_EPOCHS} passed epochs`)
  const out = passed
    .map((e) => {
      const epoch = requireEpochNumber(e.epoch)
      if (epoch < 1 || epoch >= granted) throw new Error('a passed epoch comes after epoch 0 and before the one granted')
      require32(e.secret, 'epoch secret')
      if (!Number.isSafeInteger(e.leftAt) || e.leftAt < 0) throw new Error('leftAt must be a non-negative integer')
      return { epoch, secret: base64urlnopad.encode(e.secret), left: e.leftAt }
    })
    .sort((a, b) => a.epoch - b.epoch)
  for (let i = 1; i < out.length; i += 1) {
    if (out[i]!.epoch === out[i - 1]!.epoch) throw new Error('a passed epoch is listed once')
  }
  return out
}

/** A grant's passed epochs, or undefined unless every entry is in the form
 *  `encodeEpochGrant` writes. One bad entry costs the history, not the
 *  grant: the current epoch still stands. */
function readPassedList(raw: unknown, granted: number): Array<RoomEpoch & { leftAt: number }> | undefined {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_HISTORY_EPOCHS) return undefined
  const out: Array<RoomEpoch & { leftAt: number }> = []
  for (const entry of raw) {
    if (typeof entry !== 'object' || entry === null) return undefined
    const { epoch, secret, left } = entry as Partial<PassedEpochBody>
    if (!Number.isSafeInteger(epoch) || (epoch as number) < 1 || (epoch as number) >= granted) return undefined
    if (out.length > 0 && (epoch as number) <= out[out.length - 1]!.epoch) return undefined
    if (typeof secret !== 'string' || !Number.isSafeInteger(left) || (left as number) < 0) return undefined
    let bytes: Uint8Array
    try {
      bytes = base64urlnopad.decode(secret)
    } catch {
      return undefined
    }
    if (bytes.length !== 32) return undefined
    out.push({ epoch: epoch as number, secret: bytes, leftAt: left as number })
  }
  return out
}

/** Answer one request: the current epoch sealed to the asking device, or a
 *  refusal it alone can read. */
export function encodeEpochGrant(opts: EncodeEpochGrantOptions): Event {
  require32(opts.authoritySk, 'authority secret key')
  const roomId = requireHex32(opts.roomId, 'room id')
  const device = requireHex32(opts.device, 'device pubkey')
  const request = requireHex32(opts.request, 'request id')
  const body: EpochGrantBody = { v: 1, request }
  if (opts.refused) {
    body.refused = opts.refused
  } else {
    if (!opts.epoch) throw new Error('a grant carries an epoch or a refusal')
    body.epoch = requireEpochNumber(opts.epoch.epoch)
    if (body.epoch > 0) {
      require32(opts.epoch.secret, 'epoch secret')
      body.secret = base64urlnopad.encode(opts.epoch.secret)
    }
    body.removed = [...new Set((opts.removed ?? []).map((p) => requireHex32(p, 'removed participant')))].sort()
    if (opts.members !== undefined) body.members = memberListOf(opts.members, body.removed)
    if (opts.passed !== undefined && opts.passed.length > 0) body.passed = passedListOf(opts.passed, body.epoch)
  }
  const sender = oneTimeSenderOf(opts)
  let content: string
  try {
    content = sealTo(
      JSON.stringify(body),
      sender.sk,
      device,
      opts.credential,
      opts.pqSeal !== undefined ? { pqSeal: opts.pqSeal, allowUncommittedPq: opts.allowUncommittedPq } : undefined,
    )
  } finally {
    sender.discard()
  }
  return finalizeEvent(
    {
      kind: KINDS.EPOCH_GRANT,
      created_at: opts.now,
      tags: withExpiration([
        ['d', roomId],
        ['p', device],
        ...sender.tags,
      ], opts.expiresAt),
      content,
    },
    opts.authoritySk,
  )
}

export interface DecodeEpochGrantOptions {
  roomId: string
  authority: string
  deviceSk: Uint8Array
  /** The seal key secrets this device holds: see
   *  `DecodeRekeyOptions.sealSks`. */
  sealSks?: readonly Uint8Array[]
  /** Paired PQ + classical seal keys this device holds, newest first. */
  pqSealKeys?: readonly PqSealDecryptKey[]
  request: string
  now: number
  maxAgeSeconds?: number
}

export type EpochGrant =
  | {
      epoch: RoomEpoch | { epoch: 0 }
      removed: string[]
      /** Earlier epochs handed over with `epoch`, oldest first. A member's
       *  answer through `requestRoomEpoch({ members })` carries the epochs
       *  between the requester's and `epoch` (see `MemberEpochGrant.passed`);
       *  the authority's carries the window's (`EncodeEpochGrantOptions.passed`),
       *  when its desk was given them. `leftAt` is when the room left each,
       *  when the answer said. */
      passed?: Array<RoomEpoch & { leftAt?: number }>
      /** The participants the room knows, when the answer carried them. */
      members?: string[]
      refused?: undefined
    }
  | { refused: EpochRefusal }

/** Read the authority's answer to this device's own request. Null for
 *  anything else. Note a grant for epoch 0 carries no secret: the room has
 *  never been rekeyed, and the requester already holds what it needs. */
export function decodeEpochGrant(event: Event, opts: DecodeEpochGrantOptions): EpochGrant | null {
  try {
    if (event.kind !== KINDS.EPOCH_GRANT) return null
    if (!hexEquals(event.pubkey, opts.authority)) return null
    if (!verifyEventUncached(event)) return null
    if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? EPOCH_MAX_AGE_SECONDS)) return null
    if (event.tags.find((t) => t[0] === 'd')?.[1]?.toLowerCase() !== normaliseHex(opts.roomId)) return null
    const device = getPublicKey(opts.deviceSk)
    const addressed = event.tags.find((t) => t[0] === 'p')?.[1]
    if (addressed === undefined || !hexEquals(addressed, device)) return null
    const sender = sealSender(event)
    if (sender === null) return null
    const body = JSON.parse(openSealed(event.content, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<EpochGrantBody>
    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null
    if (body.refused === 'removed' || body.refused === 'closed' || body.refused === 'unknown') return { refused: body.refused }
    if (!Number.isSafeInteger(body.epoch) || (body.epoch as number) < 0 || (body.epoch as number) > MAX_EPOCH) return null
    const removed = Array.isArray(body.removed)
      ? [...new Set(body.removed.filter((p): p is string => typeof p === 'string' && HEX64.test(p)).map(normaliseHex))].sort()
      : []
    const members = readMemberList(body.members)
    const listed = members ? { members } : {}
    if (body.epoch === 0) return { epoch: { epoch: 0 }, removed, ...listed }
    if (typeof body.secret !== 'string') return null
    const secret = base64urlnopad.decode(body.secret)
    if (secret.length !== 32) return null
    const passed = readPassedList(body.passed, body.epoch as number)
    return { epoch: { epoch: body.epoch as number, secret }, removed, ...listed, ...(passed ? { passed } : {}) }
  } catch {
    return null
  }
}

export interface HostRoomEpochOptions {
  transport: RelayTransport
  roomId: string
  authoritySk: Uint8Array
  /** The epoch-0 room key: what a request has to prove it holds. */
  roomKey: Uint8Array
  /** Where the room is now. Asked on every request, because it moves. */
  current: () => RoomEpoch
  /** Who has been removed. Asked on every request, for the same reason. */
  removed: () => ReadonlySet<string>
  /** True once the room has been closed: every request is refused. */
  closed?: () => boolean
  /**
   * Whether the room knows this participant: on the authority's member
   * list, in the room now, or let in. Consulted only once somebody has been
   * removed, and then everybody else is answered `unknown` (#207). Without
   * it, after a removal, nobody is known. Asked on every request.
   */
  known?: (participant: string) => boolean
  /**
   * Consult `known` on every request, removal or not. For a room whose epoch-0
   * key went further than its members, such as one that changed to asking
   * first after a link that carried the key: holding that key proves nothing.
   */
  requireKnown?: boolean
  /** The participants to tell a granted device about, so its own member
   *  desk knows them too. Asked on every grant. */
  members?: () => readonly string[]
  /**
   * The epochs the room has left, with their secrets and when it left
   * each: every grant carries those still in the window, so a newcomer
   * reads the last month as a returning member does. Asked on every grant.
   * Whatever a grant could not carry (epoch 0, an epoch not before the
   * current one, a bad secret) is left out rather than costing the grant.
   */
  past?: () => readonly LeftEpoch[]
  /**
   * The newest credential the authority has seen for a device, from the
   * roster. An answer is sealed to the newer of this and the one the
   * request carries, so a thief replaying a device's older, still-live
   * credential is answered under the seal key the device minted since.
   * Keep it monotone: a roster entry carrying an older credential than one
   * already seen must not replace it, or the thief can publish one.
   */
  credentialFor?: (device: string) => DeviceCredential | undefined
  /** Optional known ML-KEM-768 encapsulation key per device (from the roster). */
  pqSealFor?: (device: string) => Uint8Array | string | undefined
  /** Somebody the room does not know asked, after a removal: what an app
   *  turns into "let them in?". Called once per participant, and again
   *  every `reportUnknownEvery` seconds while they keep asking. Letting them in
   *  is making `known` say yes; the requester's next ask is then granted. */
  onUnknown?: (request: EpochRequest) => void
  /** Seconds before a participant still unknown and still asking is
   *  reported again. Default 60. An `unknown` answer goes on the wire at
   *  the same cadence: a fresh request inside it is reported to nobody and
   *  answered with silence. */
  reportUnknownEvery?: number
  policy?: RoomPolicy
  legacyParticipants?: ReadonlySet<string>
  now?: () => number
  onGranted?: (request: EpochRequest) => void
  /** Called for every refusal, including one the limits below kept off the
   *  wire. */
  onRefused?: (request: EpochRequest, why: EpochRefusal) => void
  /** A conference room's end: every grant carries it as an expiration. */
  expiresAt?: ExpirationDeadline
  /** Seal every grant from a one-time key (`EncodeEpochGrantOptions.oneTimeSender`).
   *  Off by default; turn it on only once every client reads one-time
   *  senders (fold-kit 0.13.0 and the clients built on it). */
  oneTimeSender?: boolean
  /** Seconds before the same participant is sent a `removed` or `closed`
   *  refusal again. Default 3600 (`REFUSE_AGAIN_AFTER_SECONDS`). A request
   *  inside it is not answered, so the asker times out instead. */
  refuseAgainAfter?: number
  /** Refusals of any kind published in any 60 seconds, whoever asks.
   *  Default 20 (`MAX_REFUSALS_PER_MINUTE`). Grants are never limited. */
  maxRefusalsPerMinute?: number
  /** The random wait, in milliseconds, before any answer is published,
   *  grant or refusal. Default `[500, 2000]` (`DEFAULT_REPLY_DELAY_MS`);
   *  `[0, 0]` answers at once, as before. */
  replyDelayMs?: ReplyDelayRange
  /** For tests: a source of numbers in [0, 1). Default `Math.random`. */
  random?: () => number
  /** For tests: how the wait is timed. Default `setTimeout`. */
  schedule?: ReplySchedule
}

/** What a desk hands over of `past()`: the window's epochs below the one it
 *  grants, leaving out anything `encodeEpochGrant` would refuse, so a bad
 *  entry costs the history and never the grant. */
function passedFor(past: (() => readonly LeftEpoch[]) | undefined, granted: number, now: number): LeftEpoch[] {
  if (!past) return []
  let given: readonly LeftEpoch[]
  try {
    given = past()
  } catch {
    return []
  }
  if (!Array.isArray(given)) return []
  const carried = given.filter(
    (e) =>
      typeof e === 'object' &&
      e !== null &&
      Number.isSafeInteger(e.epoch) &&
      e.epoch >= 1 &&
      e.epoch < granted &&
      e.secret instanceof Uint8Array &&
      e.secret.length === 32 &&
      Number.isSafeInteger(e.leftAt) &&
      e.leftAt >= 0,
  )
  return epochsInWindow(carried, now)
}

/**
 * The credential to seal an answer to: the one the request carries, unless
 * the room has seen a newer one for the same device and participant that
 * still verifies. Shared by both desks.
 */
export function sealCredential(
  request: { device: string; participant: string },
  presented: DeviceCredential,
  credentialFor: ((device: string) => DeviceCredential | undefined) | undefined,
  roomId: string,
  now: number,
): DeviceCredential {
  let known: DeviceCredential | undefined
  try {
    known = credentialFor?.(request.device)
  } catch {
    known = undefined
  }
  if (!known) return presented
  const verdict = verifyDeviceCredential(known, { roomId, now })
  if (!verdict.ok || verdict.device !== normaliseHex(request.device) || verdict.participant !== normaliseHex(request.participant)) return presented
  return newerCredential(presented, known)
}

/**
 * Answer epoch requests for as long as the handle is open. What a keeper
 * runs beside its invitation desk: a member arriving, or returning, after
 * a rekey is handed the current epoch on proof of who it is and that it was
 * admitted, and a removed participant is told no. This is where removal is
 * enforced against the link: the link still admits its holder to the room's
 * *secret*, which opens epoch 0 and nothing after it. A request with no
 * admission proof, or one made under some other key, is not answered at
 * all: a stranger learns nothing, not even that a desk is here.
 *
 * The admission proof is made under the epoch-0 room key, which a removed
 * member still holds, so removal by participant alone is undone by a fresh
 * key (#207). Once anyone has been removed the desk therefore grants only
 * to participants the room knows (`known`), and answers anybody else
 * `unknown` until a member lets them in. A room that has never removed
 * anybody is answered exactly as before.
 *
 * Every answer waits a random `replyDelayMs` first, and refusals are
 * rationed: one a participant per `refuseAgainAfter` (per
 * `reportUnknownEvery` for `unknown`), and `maxRefusalsPerMinute` in all.
 * A removed member who still holds the room key can otherwise ask with
 * fresh requests for ever and time each signed reply, which tells them
 * when the authority is online. What an answer says is unchanged.
 */
export function hostRoomEpoch(opts: HostRoomEpochOptions): { close(): void } {
  require32(opts.authoritySk, 'authority secret key')
  require32(opts.roomKey, 'room key')
  const roomId = requireHex32(opts.roomId, 'room id')
  const authority = getPublicKey(opts.authoritySk)
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))
  const answered = new Set<string>()
  /** Requests answered `unknown`, which the requester sends again while it
   *  waits: answered again only once they are known. */
  const waiting = new Set<string>()
  /** When each unknown participant was last reported through `onUnknown`,
   *  so one still waiting is reported again only after `reportUnknownEvery`. */
  const reported = new Map<string, number>()
  const bound = (set: Set<string>): void => {
    if (set.size > 256) set.delete(set.values().next().value!)
  }
  const refusals = new RefusalLimiter({ perMinute: opts.maxRefusalsPerMinute })
  const delayRange = opts.replyDelayMs ?? DEFAULT_REPLY_DELAY_MS
  const random = opts.random ?? Math.random
  const schedule = opts.schedule ?? defaultReplySchedule
  /** Requests waiting out their delay, each with how to cancel it. Bounded:
   *  a request turned away while it is full is answered on its retry. */
  const pending = new Map<string, () => void>()
  let closed = false
  const unsub = opts.transport.subscribe(
    [{ kinds: [KINDS.EPOCH_REQUEST], '#d': [roomId], '#p': [authority] }],
    (event) => {
      if (closed) return
      const read = readEpochRequest(event, {
        roomId,
        authoritySk: opts.authoritySk,
        roomKey: opts.roomKey,
        now: now(),
        policy: opts.policy,
        legacyParticipants: opts.legacyParticipants,
      })
      if (!read || answered.has(read.request.request) || pending.has(read.request.request)) return
      const request = read.request
      const reply = (): void => {
        pending.delete(request.request)
        if (closed) return
        let refused: EpochRefusal | undefined
        if (opts.closed?.()) refused = 'closed'
        else if (opts.removed().has(request.participant)) refused = 'removed'
        else if ((opts.requireKnown || opts.removed().size > 0) && !opts.known?.(request.participant)) refused = 'unknown'
        if (refused === 'unknown') {
          if (waiting.has(request.request)) return
          waiting.add(request.request)
          bound(waiting)
        } else {
          waiting.delete(request.request)
          answered.add(request.request)
          bound(answered)
        }
        const quiet = refused !== undefined && !refusals.allow(
          request.participant,
          refused === 'unknown' ? (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS) : (opts.refuseAgainAfter ?? REFUSE_AGAIN_AFTER_SECONDS),
          now(),
        )
        if (!quiet) {
          let grant: Event
          try {
            const sealCred = sealCredential(request, read.credential, opts.credentialFor, roomId, now())
            let knownPq: Uint8Array | string | undefined
            try { knownPq = opts.pqSealFor?.(request.device) } catch { knownPq = undefined }
            const pqSeal = knownPq ?? request.pqSeal
            if (refused) {
              grant = encodeEpochGrant({
                roomId,
                authoritySk: opts.authoritySk,
                device: request.device,
                request: request.request,
                now: now(),
                refused,
                credential: sealCred,
                ...(pqSeal !== undefined ? { pqSeal, allowUncommittedPq: knownPq === undefined } : {}),
                expiresAt: opts.expiresAt,
                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),
              })
            } else {
              const epoch = opts.current()
              grant = encodeEpochGrant({
                roomId,
                authoritySk: opts.authoritySk,
                device: request.device,
                request: request.request,
                now: now(),
                epoch,
                removed: [...opts.removed()],
                ...(opts.members ? { members: [...opts.members()] } : {}),
                ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),
                credential: sealCred,
                ...(pqSeal !== undefined ? { pqSeal, allowUncommittedPq: knownPq === undefined } : {}),
                expiresAt: opts.expiresAt,
                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),
              })
            }
          } catch {
            return
          }
          opts.transport.publish(grant).catch(() => {})
        }
        if (refused === 'unknown' && now() - (reported.get(request.participant) ?? -Infinity) >= (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS)) {
          reported.set(request.participant, now())
          if (reported.size > 256) reported.delete(reported.keys().next().value!)
          opts.onUnknown?.(request)
        }
        if (!refused) reported.delete(request.participant)
        if (!refused) refusals.forget(request.participant)
        if (refused) opts.onRefused?.(request, refused)
        else opts.onGranted?.(request)
      }
      const delay = replyDelay(delayRange, random)
      if (delay === 0) {
        reply()
        return
      }
      if (pending.size >= 256) return
      pending.set(request.request, () => {})
      const cancel = schedule(reply, delay)
      if (pending.has(request.request)) pending.set(request.request, cancel)
    },
  )
  return {
    close() {
      if (closed) return
      closed = true
      for (const cancel of pending.values()) cancel()
      pending.clear()
      unsub()
    },
  }
}

export interface RequestRoomEpochOptions {
  transport: RelayTransport
  roomId: string
  authority: string
  deviceSk: Uint8Array
  /** The epoch-0 room key, which proves this device was admitted. */
  roomKey: Uint8Array
  credential: DeviceCredential
  proof?: KindredProof
  now?: () => number
  timeoutMs?: number
  retryMs?: number
  /** A conference room's end: the request carries it as an expiration. */
  expiresAt?: ExpirationDeadline
  /** Ask the room's current members too (`memberEpochSource`): the first
   *  answer that checks out, the authority's or a member's, settles it. */
  members?: MemberEpochSource
  /** The authority said the room does not know this participant yet. Not
   *  final: the ask goes on, and a member letting them in settles it. */
  onUnknown?: () => void
  /** The seal key secrets this device holds. Asked on every answer,
   *  because a credential may renew while the ask is out. */
  sealSks?: () => readonly Uint8Array[]
  /** Paired PQ + classical seal keys this device holds. */
  pqSealKeys?: () => readonly PqSealDecryptKey[]
  /** Optional explicit ML-KEM-768 encapsulation key advertised in this request. */
  pqSeal?: Uint8Array | string
  /** Set `true` to mint an ephemeral ML-KEM-768 keypair when `pqSeal` is omitted. */
  pq?: boolean
}

/** Thrown when the authority answered, and the answer was no. */
export class EpochRefusedError extends Error {
  readonly refused: EpochRefusal
  constructor(refused: EpochRefusal) {
    super(
      refused === 'removed'
        ? 'you were removed from this room'
        : refused === 'unknown'
          ? 'nobody in this room has let you in yet'
          : 'this room has been closed',
    )
    this.name = 'EpochRefusedError'
    this.refused = refused
  }
}

/** Ask the authority where the room is, and wait for the answer. Rejects
 *  with `EpochRefusedError` on a refusal, and with a plain error when
 *  nobody answers inside the timeout. `unknown` is not final: the ask goes
 *  on, and only a timeout after it rejects, with `EpochRefusedError`. */
export function requestRoomEpoch(opts: RequestRoomEpochOptions): Promise<Exclude<EpochGrant, { refused: EpochRefusal }>> {
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))
  const roomId = requireHex32(opts.roomId, 'room id')
  const device = getPublicKey(opts.deviceSk)
  const ephemeralPq = opts.pq === true && opts.pqSeal === undefined ? generatePqSealKey() : undefined
  const requestPq = opts.pqSeal !== undefined ? opts.pqSeal : ephemeralPq?.ek
  const request = encodeEpochRequest({
    roomId,
    authority: opts.authority,
    deviceSk: opts.deviceSk,
    roomKey: opts.roomKey,
    credential: opts.credential,
    proof: opts.proof,
    ...(requestPq !== undefined ? { pqSeal: requestPq } : {}),
    now: now(),
    expiresAt: opts.expiresAt,
  })
  return new Promise((resolve, reject) => {
    let settled = false
    let retry: ReturnType<typeof setInterval> | undefined
    let expiry: ReturnType<typeof setTimeout> | undefined
    let unsub = () => {}
    let stopMembers = () => {}
    let unknown = false
    const finish = (settle: () => void): void => {
      if (settled) return
      settled = true
      if (retry !== undefined) clearInterval(retry)
      if (expiry !== undefined) clearTimeout(expiry)
      unsub()
      stopMembers()
      ephemeralPq?.seed.fill(0)
      settle()
    }
    const pqKeys = (): readonly PqSealDecryptKey[] => {
      const caller = opts.pqSealKeys?.() ?? []
      if (!ephemeralPq) return caller
      return [{ pqSeed: ephemeralPq.seed, pqEk: ephemeralPq.ek }, ...caller]
    }
    unsub = opts.transport.subscribe([{ kinds: [KINDS.EPOCH_GRANT], '#d': [roomId], '#p': [device] }], (event) => {
      const grant = decodeEpochGrant(event, {
        roomId,
        authority: opts.authority,
        deviceSk: opts.deviceSk,
        sealSks: opts.sealSks?.(),
        pqSealKeys: pqKeys(),
        request: request.id,
        now: now(),
      })
      if (!grant) return
      if (grant.refused === 'unknown') {
        if (!unknown) opts.onUnknown?.()
        unknown = true
      } else if (grant.refused) finish(() => reject(new EpochRefusedError(grant.refused)))
      else finish(() => resolve(grant))
    })
    if (settled) unsub()
    if (opts.members && !settled) {
      stopMembers = opts.members.start((grant) => finish(() => resolve(grant)))
      if (settled) stopMembers()
    }
    const ask = (): void => {
      if (!settled) opts.transport.publish(request).catch(() => {})
    }
    expiry = setTimeout(
      () =>
        finish(() =>
          reject(unknown ? new EpochRefusedError('unknown') : new Error('the room has moved to a newer epoch and its keeper is not answering')),
        ),
      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    )
    ;(expiry as unknown as { unref?: () => void }).unref?.()
    retry = setInterval(ask, opts.retryMs ?? DEFAULT_RETRY_MS)
    ;(retry as unknown as { unref?: () => void }).unref?.()
    ask()
  })
}

// ---------------------------------------------------------------------------
// The admin list
// ---------------------------------------------------------------------------

function adminsMessage(roomId: string, epoch: number, admins: string[]): Uint8Array {
  return sha256(new TextEncoder().encode(`kithmoot/v1/admins:${roomId}:${epoch}:${admins.join(',')}`))
}

/** Canonical form of an admin list: lower-case, deduplicated, sorted. */
export function canonicalAdmins(admins: readonly string[]): string[] {
  return [...new Set(admins.map((a) => requireHex32(a, 'admin pubkey')))].sort()
}

export interface SignAdminsOptions {
  roomId: string
  epoch: number
  admins: readonly string[]
  authoritySk: Uint8Array
}

/**
 * Channel names a room may be told about.
 *
 * Deliberately stricter than `deriveChannel`, which accepts any string of
 * 1..64 characters because it is only doing HKDF and has no opinion. A name
 * in the REGISTRY is different: it is announced to every client, rendered as
 * a label, and handed to an agent as its thread id. So it is held to a shape
 * that survives all three without escaping, normalising or truncating -
 * lower case, digits and hyphens, opening on an alphanumeric.
 *
 * The consequence worth stating: a name is stored and compared exactly as
 * written here, so a client, an agent adapter and a relay all mean the same
 * string by it, and nothing anywhere has to guess at a canonical form.
 */
export const CHANNEL_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/

/**
 * Names the registry will not carry, because the room already means
 * something by them: `agents` is the backchannel, `transcript` is what was
 * said, `minutes` is what the scribe wrote. Deriving them still works - they
 * are ordinary channels to the crypto - but announcing one as a place to
 * chat would put two different things under one name.
 */
export const RESERVED_CHANNELS: readonly string[] = ['agents', 'minutes', 'transcript']

/** Canonical form of a channel list: validated, deduplicated, sorted. */
export function canonicalChannels(channels: readonly string[]): string[] {
  for (const name of channels) {
    if (typeof name !== 'string' || !CHANNEL_NAME.test(name)) throw new Error(`bad channel name: ${String(name)}`)
    if (RESERVED_CHANNELS.includes(name)) throw new Error(`reserved channel name: ${name}`)
  }
  return [...new Set(channels)].sort()
}

function channelsMessage(roomId: string, epoch: number, channels: string[]): Uint8Array {
  return sha256(new TextEncoder().encode(`kithmoot/v1/channels:${roomId}:${epoch}:${channels.join(',')}`))
}

export interface SignChannelsOptions {
  roomId: string
  epoch: number
  channels: readonly string[]
  authoritySk: Uint8Array
}

/**
 * Sign the list of channels a room has.
 *
 * Signed by the authority and bound to the epoch for exactly the reasons the
 * admin list is: every member holds the room key, so an unsigned list is the
 * first thing a member would forge, and a list valid at one epoch must not
 * be replayable into the next. This is what settles the rule that nothing a
 * chat message says may change the structure of a room - a channel exists
 * because the authority said so, or it does not exist.
 */
export function signChannels(opts: SignChannelsOptions): string {
  require32(opts.authoritySk, 'authority secret key')
  const roomId = requireHex32(opts.roomId, 'room id')
  const channels = canonicalChannels(opts.channels)
  return bytesToHex(schnorr.sign(channelsMessage(roomId, requireEpochNumber(opts.epoch), channels), opts.authoritySk))
}

export interface VerifyChannelsOptions {
  roomId: string
  epoch: number
  channels: readonly string[]
  sig: string
  authority: string
}

/** Never throws: this runs on anything a relay hands over. */
export function verifyChannels(opts: VerifyChannelsOptions): boolean {
  try {
    const roomId = requireHex32(opts.roomId, 'room id')
    const channels = canonicalChannels(opts.channels)
    const sig = hexToBytes(opts.sig)
    if (sig.length !== 64) return false
    return schnorr.verify(
      sig,
      channelsMessage(roomId, requireEpochNumber(opts.epoch), channels),
      hexToBytes(requireHex32(opts.authority, 'authority')),
    )
  } catch {
    return false
  }
}

/**
 * Sign the list of participants who may act on the room, so a client can
 * tell a keeper's announcement from anybody else's claim: the announcement
 * rides the control channel, which every member can write to, and only the
 * authority key pinned in the link can produce this.
 */
export function signAdmins(opts: SignAdminsOptions): string {
  require32(opts.authoritySk, 'authority secret key')
  const roomId = requireHex32(opts.roomId, 'room id')
  const admins = canonicalAdmins(opts.admins)
  return bytesToHex(schnorr.sign(adminsMessage(roomId, requireEpochNumber(opts.epoch), admins), opts.authoritySk))
}

export interface VerifyAdminsOptions {
  roomId: string
  epoch: number
  admins: readonly string[]
  sig: string
  authority: string
}

export function verifyAdmins(opts: VerifyAdminsOptions): boolean {
  try {
    const roomId = requireHex32(opts.roomId, 'room id')
    const admins = canonicalAdmins(opts.admins)
    const sig = hexToBytes(opts.sig)
    if (sig.length !== 64) return false
    return schnorr.verify(sig, adminsMessage(roomId, requireEpochNumber(opts.epoch), admins), hexToBytes(requireHex32(opts.authority, 'authority')))
  } catch {
    return false
  }
}

/** Every wire-format literal this module owns (each one a kithmoot protocol string), frozen for
 *  `src/labels.test.ts`, which checks each module against its own exported
 *  list rather than scanning file text for matching comments. Pure data -
 *  adding this export changes no runtime behaviour. */
export const EPOCH_LABELS = [
  "kithmoot/v1/admins:",
  "kithmoot/v1/channels:",
  "kithmoot/v1/epoch-id",
  "kithmoot/v1/epoch-key",
  "kithmoot/v1/epoch-request-key",
  "kithmoot/v1/epoch-request:",
] as const
