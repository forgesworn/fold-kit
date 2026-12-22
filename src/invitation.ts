import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha2'
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils'
import { schnorr } from '@noble/curves/secp256k1.js'
import { base64urlnopad } from '@scure/base'
import { nip44 } from 'nostr-tools'
import { finalizeEvent, generateSecretKey, getPublicKey, type Event } from 'nostr-tools/pure'
import { hexEquals, normaliseHex } from './hex.js'
import { KINDS } from './kinds.js'
import type { RelayTransport } from './transport.js'
import { verifyEventUncached } from './verify.js'
import { withExpiration } from './expiration.js'
import { deriveRoom } from './room.js'
import { HISTORY_WINDOW_SECONDS, MAX_EPOCH, MAX_HISTORY_EPOCHS, type LeftEpoch, type RoomEpoch } from './epoch.js'
import type { ParticipantIdentity } from './identity.js'
import { decodeInvitationDecline, InvitationDeclinedError } from './invitation-decline.js'
import { DEFAULT_REPLY_DELAY_MS, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'
import { generatePqSealKey, hybridSealTo, openSealed, parsePqSealEk } from './seal.js'

const INVITATION_ID_INFO = 'kithmoot/v2/invitation-id'
const INVITATION_REQUEST_KEY_INFO = 'kithmoot/v2/invitation-request-key'
const OWNER_INVITATION_ID_INFO = 'kithmoot/v8/invitation-id'
const OWNER_INVITATION_REQUEST_KEY_INFO = 'kithmoot/v8/invitation-request-key'
const INVITATION_ACCOUNT_PROOF = 'kithmoot/v2/invitation-account-proof'
const INVITATION_MAX_AGE_SECONDS = 90
const DEFAULT_TIMEOUT_MS = 60_000
const DEFAULT_RETRY_MS = 2_000
/** A delegated responder cannot silently make its authority permanent. */
export const INVITATION_DELEGATION_TTL_SECONDS = 12 * 60 * 60
/** Bounds both verification work and the size of a grant from a hostile peer. */
export const MAX_INVITATION_DELEGATION_DEPTH = 16

/**
 * What a share link grants.
 *
 * `bearer` proves that somebody received the link. It is not a traffic key.
 * `inviter` pins the root pubkey allowed to establish a room-bound responder
 * chain, so another bearer can ask to enter but cannot nominate an authority
 * or substitute a room of their own.
 */
export interface RoomInvitation {
  bearer: Uint8Array
  inviter: string
  /** Version 3 group link: admission is stored encrypted on the relays. */
  persistent?: true
  /** Version 8 link naming the existing room whose key was changed.
   * Only its pinned owner may approve requests. */
  ownerApprovedRoom?: string
  /**
   * The room's authority, when it is not `inviter`: lower-case hex, carried
   * as `o` by a version 5 link. A member makes one when nobody can answer
   * the room's own link any more: the member's fresh key is the inviter and
   * answers requests to join, and this names the key that signs the room's
   * rekeys, which every member already pinned. Absent from every link whose
   * inviter is the room's authority. Only the link's maker writes it; a
   * responder in the link's chain cannot change it.
   */
  authority?: string
}

/**
 * The room's authority for a link: the key a joiner pins to follow rekeys and
 * to prove admission when it asks for an epoch. `authority` when the link
 * names one, else the inviter, as for every link before version 5.
 */
export function invitationAuthority(invitation: RoomInvitation): string {
  return invitation.authority ?? invitation.inviter
}

/** The private half retained by the browser that created an invitation. */
export interface RoomInvitationHost {
  invitation: RoomInvitation
  inviterSk: Uint8Array
}

/**
 * One hop in the authority chain rooted at the inviter pubkey in the link.
 *
 * Every field that gives the certificate meaning is signed. In particular,
 * `invitation` binds it to one bearer-derived rendezvous and `room` to one
 * traffic-secret derivation, so a member delegated for an old link cannot
 * answer a replacement or substitute another room.
 */
export interface InvitationDelegation {
  invitation: string
  room: string
  issuer: string
  delegate: string
  expiresAt: number
  sig: string
}

/** The capability an admitted browser retains so it can answer the next
 * joiner even after the creator has left. */
export interface RoomInvitationDelegate {
  delegateSk: Uint8Array
  chain: InvitationDelegation[]
}

/** The result of admission: room traffic capability plus bounded authority
 * to keep this particular invitation available. */
export interface RoomAdmission {
  secret: Uint8Array
  delegate: RoomInvitationDelegate
  /**
   * The epoch the responder says the room is at. A hint, not a key: the
   * secret above opens epoch 0, and a room that has been rekeyed is read
   * only with the current epoch's secret, which the room's authority hands
   * to a member on proof of who it is (see `epoch.ts`). A joiner told the
   * room is ahead asks before it announces; one told nothing waits a
   * moment for the rekey events themselves. Absent from a responder that
   * predates epochs.
   */
  epoch?: number
}

export interface OwnerApprovedRoomEpoch extends RoomEpoch {
  /** When the room left the legacy key, for readers retaining old history. */
  rotatedAt: number
  /** The inviter answers epoch requests for this room: a member that misses
   *  a rekey may ask it, and only it, to catch up. Absent, the grant says
   *  nothing about a desk, as every grant did before. */
  desk?: 'authority'
  /** The room's earlier epochs a member still reads, oldest first: each
   *  after epoch 0 and before `epoch`, listed once, at most
   *  `MAX_HISTORY_EPOCHS`, and left between `rotatedAt` and the grant and
   *  within `HISTORY_WINDOW_SECONDS` of it. Writing a grant drops those the
   *  window no longer covers; reading one refuses a grant that carries one.
   *  Absent when there are none. */
  passed?: LeftEpoch[]
}

export interface OwnerApprovedRoomAdmission {
  /** The original secret still identifies the room and its earlier history. */
  secret: Uint8Array
  epoch: OwnerApprovedRoomEpoch
}

function require32(bytes: Uint8Array, what: string): void {
  if (bytes.length !== 32) throw new Error(`${what} must be 32 bytes`)
}

function requireHex32(value: string, what: string): string {
  if (!/^[0-9a-f]{64}$/i.test(value)) throw new Error(`${what} must be 32-byte hex`)
  return normaliseHex(value)
}

function requirePubkey(pubkey: string): string {
  return requireHex32(pubkey, 'inviter pubkey')
}

/** Create a bearer plus a fresh, unlinkable inviter key for one share URL. */
export function createRoomInvitation(persistent = false): RoomInvitationHost {
  const inviterSk = generateSecretKey()
  return {
    invitation: { bearer: randomBytes(32), inviter: getPublicKey(inviterSk), ...(persistent ? { persistent: true } : {}) },
    inviterSk,
  }
}

/** Validate and canonicalise an invitation crossing a URL/storage boundary. */
export function roomInvitation(bearer: Uint8Array, inviter: string, persistent = false): RoomInvitation {
  require32(bearer, 'invitation bearer')
  return { bearer, inviter: requirePubkey(inviter), ...(persistent ? { persistent: true } : {}) }
}

/** Public rendezvous id. Relays see this and timing, but cannot derive the bearer. */
export function deriveInvitationId(invitation: RoomInvitation): string {
  require32(invitation.bearer, 'invitation bearer')
  const room = invitation.ownerApprovedRoom
  if (room !== undefined && (invitation.persistent || invitation.authority !== undefined)) {
    throw new Error('an owner-approved invitation must name its own room authority')
  }
  const salt = room === undefined ? undefined : hexToBytes(requireHex32(room, 'room id'))
  const bytes = hkdf(sha256, invitation.bearer, salt, room === undefined ? INVITATION_ID_INFO : OWNER_INVITATION_ID_INFO, 32)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

function requestKey(invitation: RoomInvitation): Uint8Array {
  const room = invitation.ownerApprovedRoom
  const salt = room === undefined ? undefined : hexToBytes(requireHex32(room, 'room id'))
  return hkdf(sha256, invitation.bearer, salt, room === undefined ? INVITATION_REQUEST_KEY_INFO : OWNER_INVITATION_REQUEST_KEY_INFO, 32)
}

interface InvitationRequestBody {
  v: 1
  device: string
  /** What the person asking calls themselves, so a host who is asked
   *  before letting people in has a name to decide on. Optional, and a
   *  claim like any name: the host's card says who *says* they are. */
  name?: string
  /** A claimed account or room identity. This does not establish control
   *  of that account; only a matching accountProof can do that. */
  participant?: string
  accountProof?: Event
  /** Optional base64url ML-KEM-768 encapsulation key for 0-RTT hybrid PQ grant sealing. */
  pq?: string
}

/** How much of a name an admission request carries. The same bound as a
 *  display name on the roster. */
const MAX_REQUEST_NAME_LENGTH = 64

export interface EncodeInvitationRequestOptions {
  invitation: RoomInvitation
  requesterSk: Uint8Array
  now: number
  name?: string
  participant?: string
  /** Account-signed proof bound to this invitation, request device and time.
   *  The proof stays inside the bearer-encrypted request, never a public relay
   *  event. Without it, `participant` remains an unverified claim. */
  accountProof?: Event
  /** Ephemeral ML-KEM-768 encapsulation key for 0-RTT hybrid PQ grant sealing. */
  pqEk?: Uint8Array | string
}

export interface EncodeInvitationAccountProofOptions {
  invitation: RoomInvitation
  device: string
  identity: ParticipantIdentity
  now: number
}

/** Prove control of an account for one ephemeral admission device. This is
 * deliberately separate from a room device credential: a guest does not yet
 * know the room or its traffic key, and this proof grants neither. */
export async function encodeInvitationAccountProof(opts: EncodeInvitationAccountProofOptions): Promise<Event> {
  if (!Number.isSafeInteger(opts.now) || opts.now < 0) throw new Error('invalid invitation account proof time')
  const device = requirePubkey(opts.device), participant = requirePubkey(opts.identity.pubkey)
  const proof = await opts.identity.signEvent({
    kind: KINDS.INVITATION_REQUEST,
    created_at: opts.now,
    tags: [['t', INVITATION_ACCOUNT_PROOF], ['d', deriveInvitationId(opts.invitation)], ['p', requirePubkey(opts.invitation.inviter)]],
    content: JSON.stringify({ v: 1, device }),
  })
  if (!accountProofMatches(proof, { invitation: opts.invitation, device, participant, now: opts.now })) throw new Error('invalid invitation account proof from signer')
  return proof
}

function accountProofMatches(raw: unknown, opts: { invitation: RoomInvitation; device: string; participant?: string; now: number }): boolean {
  try {
    if (!raw || typeof raw !== 'object' || !opts.participant) return false
    const proof = raw as Event
    if (proof.kind !== KINDS.INVITATION_REQUEST || proof.created_at !== opts.now || !hexEquals(proof.pubkey, opts.participant)) return false
    if (JSON.stringify(proof.tags) !== JSON.stringify([['t', INVITATION_ACCOUNT_PROOF], ['d', deriveInvitationId(opts.invitation)], ['p', requirePubkey(opts.invitation.inviter)]])) return false
    if (proof.content !== JSON.stringify({ v: 1, device: requirePubkey(opts.device) })) return false
    return verifyEventUncached(proof)
  } catch { return false }
}

/** Who is asking, as decoded from a request. */
export interface InvitationRequest {
  device: string
  request: string
  /** The signed request event's `created_at`. A grant must go out within
   *  90 seconds of it, so a host that asks somebody knows how long it has.
   *  `decodeInvitationRequest` always sets it. */
  createdAt?: number
  name?: string
  participant?: string
  /** Present only after fresh signature verification of an account proof
   *  bound to this exact invitation, request-signing device and timestamp.
   *  Never authorise automatic admission from `participant` alone. */
  verifiedParticipant?: string
  /** Ephemeral ML-KEM-768 encapsulation key advertised by the requester. */
  pqEk?: Uint8Array
}

/** Prove possession of the bearer without putting it, or a traffic key, on a relay. */
export function encodeInvitationRequest(opts: EncodeInvitationRequestOptions): Event {
  require32(opts.requesterSk, 'requester secret key')
  const device = getPublicKey(opts.requesterSk)
  const body: InvitationRequestBody = { v: 1, device }
  const name = opts.name?.trim().slice(0, MAX_REQUEST_NAME_LENGTH)
  if (name) body.name = name
  if (opts.participant !== undefined) body.participant = requirePubkey(opts.participant)
  if (opts.accountProof !== undefined) {
    if (!accountProofMatches(opts.accountProof, { invitation: opts.invitation, device, participant: body.participant, now: opts.now })) throw new Error('invalid invitation account proof')
    body.accountProof = opts.accountProof
  }
  if (opts.pqEk !== undefined) {
    const ek = parsePqSealEk(opts.pqEk)
    if (!ek) throw new Error('invalid ML-KEM-768 encapsulation key')
    body.pq = base64urlnopad.encode(ek)
  }
  return finalizeEvent(
    {
      kind: KINDS.INVITATION_REQUEST,
      created_at: opts.now,
      tags: [
        ['d', deriveInvitationId(opts.invitation)],
        ['p', requirePubkey(opts.invitation.inviter)],
      ],
      content: nip44.v2.encrypt(JSON.stringify(body), requestKey(opts.invitation)),
    },
    opts.requesterSk,
  )
}

export interface DecodeInvitationRequestOptions {
  invitation: RoomInvitation
  now: number
  maxAgeSeconds?: number
}

/** Returns null for all malformed, stale, wrongly addressed, or unauthorised asks. */
export function decodeInvitationRequest(
  event: Event,
  opts: DecodeInvitationRequestOptions,
): InvitationRequest | null {
  try {
    if (event.kind !== KINDS.INVITATION_REQUEST) return null
    if (!verifyEventUncached(event)) return null
    if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? INVITATION_MAX_AGE_SECONDS)) return null
    if (event.tags.find((t) => t[0] === 'd')?.[1] !== deriveInvitationId(opts.invitation)) return null
    const addressed = event.tags.find((t) => t[0] === 'p')?.[1]
    if (addressed === undefined || !hexEquals(addressed, opts.invitation.inviter)) return null

    const body = JSON.parse(
      nip44.v2.decrypt(event.content, requestKey(opts.invitation)),
    ) as Partial<InvitationRequestBody>
    if (body.v !== 1 || typeof body.device !== 'string') return null
    if (!hexEquals(body.device, event.pubkey)) return null
    const decoded: InvitationRequest = { device: requirePubkey(body.device), request: event.id, createdAt: event.created_at }
    // Optional, and dropped rather than refused when malformed: a host
    // that cannot read the name can still let the device in.
    if (typeof body.name === 'string') {
      const name = body.name.trim().slice(0, MAX_REQUEST_NAME_LENGTH)
      if (name) decoded.name = name
    }
    if (typeof body.participant === 'string' && /^[0-9a-f]{64}$/i.test(body.participant)) decoded.participant = body.participant.toLowerCase()
    if (accountProofMatches(body.accountProof, { invitation: opts.invitation, device: decoded.device, participant: decoded.participant, now: event.created_at })) decoded.verifiedParticipant = decoded.participant
    if (body.pq !== undefined) {
      const ek = parsePqSealEk(body.pq)
      if (!ek) return null
      decoded.pqEk = ek
    }
    return decoded
  } catch {
    return null
  }
}

function delegationMessage(
  invitation: string,
  room: string,
  issuer: string,
  delegate: string,
  expiresAt: number,
): Uint8Array {
  return sha256(
    new TextEncoder().encode(
      `kithmoot/v2/invitation-delegation:${invitation}:${room}:${issuer}:${delegate}:${expiresAt}`,
    ),
  )
}

function issueInvitationDelegation(
  invitation: RoomInvitation,
  room: string,
  issuerSk: Uint8Array,
  delegate: string,
  expiresAt: number,
): InvitationDelegation {
  const invitationId = deriveInvitationId(invitation)
  const canonicalRoom = requireHex32(room, 'room id')
  const issuer = getPublicKey(issuerSk)
  const canonicalDelegate = requirePubkey(delegate)
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0) throw new Error('delegation expiry must be unix seconds')
  return {
    invitation: invitationId,
    room: canonicalRoom,
    issuer,
    delegate: canonicalDelegate,
    expiresAt,
    sig: bytesToHex(
      schnorr.sign(
        delegationMessage(invitationId, canonicalRoom, issuer, canonicalDelegate, expiresAt),
        issuerSk,
      ),
    ),
  }
}

/**
 * Verify a whole chain and return the pubkey authorised by its final hop.
 * An empty chain names the root inviter itself.
 */
export function verifyInvitationDelegation(
  invitation: RoomInvitation,
  chain: InvitationDelegation[],
  now: number,
): string | null {
  try {
    if (!Array.isArray(chain) || chain.length > MAX_INVITATION_DELEGATION_DEPTH) return null
    const invitationId = deriveInvitationId(invitation)
    let room: string | undefined
    let authority = requirePubkey(invitation.inviter)
    for (const raw of chain) {
      if (typeof raw !== 'object' || raw === null) return null
      const cert: InvitationDelegation = {
        invitation: normaliseHex(raw.invitation),
        room: requireHex32(raw.room, 'room id'),
        issuer: requirePubkey(raw.issuer),
        delegate: requirePubkey(raw.delegate),
        expiresAt: raw.expiresAt,
        sig: normaliseHex(raw.sig),
      }
      if (!hexEquals(cert.invitation, invitationId)) return null
      if (room !== undefined && !hexEquals(cert.room, room)) return null
      room = cert.room
      if (!hexEquals(cert.issuer, authority)) return null
      if (!Number.isSafeInteger(cert.expiresAt) || cert.expiresAt <= now) return null
      if (hexToBytes(cert.sig).length !== 64) return null
      if (
        !schnorr.verify(
          hexToBytes(cert.sig),
          delegationMessage(cert.invitation, cert.room, cert.issuer, cert.delegate, cert.expiresAt),
          hexToBytes(cert.issuer),
        )
      ) return null
      authority = cert.delegate
    }
    return authority
  } catch {
    return null
  }
}

interface InvitationGrantBody {
  v: 2
  request: string
  secret: string
  /** Root-to-requester chain. The last hop is minted by this grant's signer. */
  delegation: InvitationDelegation[]
  /** The epoch the responder is at. See `RoomAdmission.epoch`. */
  epoch?: number
}

interface OwnerApprovedGrantBody {
  v: 3
  request: string
  secret: string
  epoch: number
  epochSecret: string
  rotatedAt: number
  /** Only when the grant names the desk. See `OwnerApprovedRoomEpoch.desk`. */
  desk?: 'authority'
  /** Oldest first, and only when there are any. */
  passed?: ApprovedPassedEpochBody[]
}

/** A passed epoch as an owner-approved grant carries it. */
interface ApprovedPassedEpochBody {
  epoch: number
  /** base64url, like `epochSecret`. */
  secret: string
  leftAt: number
}

export interface EncodeInvitationGrantOptions {
  invitation: RoomInvitation
  inviterSk: Uint8Array
  requester: string
  request: string
  roomSecret: Uint8Array
  now: number
  /** Empty for the creator; otherwise the root-to-signer chain received when
   * this responder joined. */
  delegation?: InvitationDelegation[]
  delegationTtlSeconds?: number
  /** The epoch this responder is at, so the requester knows whether the
   *  secret it is being handed opens the live room or only its history. */
  epoch?: number
  /** A fresh epoch held by the root of an owner-approved invitation. */
  approvedEpoch?: OwnerApprovedRoomEpoch
  /** Ephemeral ML-KEM-768 encapsulation key from the requester's invitation request. */
  pqEk?: Uint8Array | string
}

function validApprovedEpoch(epoch: OwnerApprovedRoomEpoch, original: Uint8Array, at: number): boolean {
  return Number.isSafeInteger(epoch.epoch) && epoch.epoch > 0 && epoch.epoch <= MAX_EPOCH &&
    Number.isSafeInteger(epoch.rotatedAt) && epoch.rotatedAt > 0 && epoch.rotatedAt <= at &&
    epoch.secret.length === 32 && !hexEquals(bytesToHex(epoch.secret), bytesToHex(original))
}

/** Why these passed epochs cannot ride in a grant made at `at` beside
 *  `epoch`, or undefined when they can. See `OwnerApprovedRoomEpoch.passed`. */
function approvedPassedProblem(passed: readonly LeftEpoch[], epoch: OwnerApprovedRoomEpoch, at: number): string | undefined {
  if (passed.length > MAX_HISTORY_EPOCHS) return `a grant carries at most ${MAX_HISTORY_EPOCHS} passed epochs`
  const seen = new Set<number>()
  for (const e of passed) {
    if (!Number.isSafeInteger(e.epoch) || e.epoch < 1 || e.epoch >= epoch.epoch) return 'a passed epoch comes after epoch 0 and before the one granted'
    if (seen.has(e.epoch)) return 'a passed epoch is listed once'
    seen.add(e.epoch)
    if (!(e.secret instanceof Uint8Array) || e.secret.length !== 32) return 'a passed epoch secret must be 32 bytes'
    if (!Number.isSafeInteger(e.leftAt) || e.leftAt < epoch.rotatedAt || e.leftAt > at) return 'a passed epoch was left between rotatedAt and the grant'
    if (e.leftAt < at - HISTORY_WINDOW_SECONDS) return 'a passed epoch is outside the history window'
  }
  return undefined
}

/** A grant's passed epochs in the form the encoder writes, or null. */
function readApprovedPassed(raw: unknown): LeftEpoch[] | null {
  if (!Array.isArray(raw) || raw.length > MAX_HISTORY_EPOCHS) return null
  const out: LeftEpoch[] = []
  for (const entry of raw) {
    if (typeof entry !== 'object' || entry === null) return null
    const { epoch, secret, leftAt } = entry as Partial<ApprovedPassedEpochBody>
    if (typeof epoch !== 'number' || typeof secret !== 'string' || typeof leftAt !== 'number') return null
    out.push({ epoch, secret: base64urlnopad.decode(secret), leftAt })
  }
  return out.sort((a, b) => a.epoch - b.epoch)
}

/** Encrypt a room secret only to the requester and authenticate its signer
 * through the room-bound chain rooted at the inviter pinned in the link. */
export function encodeInvitationGrant(opts: EncodeInvitationGrantOptions): Event {
  require32(opts.inviterSk, 'inviter secret key')
  require32(opts.roomSecret, 'room secret')
  const inviter = getPublicKey(opts.inviterSk)
  const chain = opts.delegation ?? []
  const roomId = deriveRoom(opts.roomSecret).roomId
  const authorised = verifyInvitationDelegation(opts.invitation, chain, opts.now)
  if (authorised === null || !hexEquals(inviter, authorised)) throw new Error('responder is not delegated for invitation')
  if (chain.length > 0 && !hexEquals(chain[0]!.room, roomId)) throw new Error('delegation names another room')
  if (chain.length >= MAX_INVITATION_DELEGATION_DEPTH) throw new Error('invitation delegation is at maximum depth')
  const requester = requirePubkey(opts.requester)
  if (!/^[0-9a-f]{64}$/i.test(opts.request)) throw new Error('request id must be 32-byte hex')
  const request = normaliseHex(opts.request)
  const secret = base64urlnopad.encode(opts.roomSecret)
  let body: InvitationGrantBody | OwnerApprovedGrantBody
  if (opts.invitation.ownerApprovedRoom !== undefined) {
    const current = opts.approvedEpoch
    if (chain.length || opts.epoch !== undefined || !current || !validApprovedEpoch(current, opts.roomSecret, opts.now)) {
      throw new Error('owner-approved admission requires the root and a fresh epoch')
    }
    if (!hexEquals(opts.invitation.ownerApprovedRoom, roomId)) throw new Error('owner-approved invitation names another room')
    const desk = current.desk
    if (desk !== undefined && desk !== 'authority') throw new Error('the only desk an owner-approved grant names is the authority')
    if (current.passed !== undefined && !Array.isArray(current.passed)) throw new Error('passed epochs must be a list')
    // A host holds its epochs while time moves on. One the window no longer
    // covers is dropped rather than refused: a serving host that throws here
    // stops answering for good.
    const passed = (current.passed ?? [])
      .filter((e) => !(Number.isSafeInteger(e.leftAt) && e.leftAt < opts.now - HISTORY_WINDOW_SECONDS))
      .sort((a, b) => a.epoch - b.epoch)
    const problem = approvedPassedProblem(passed, current, opts.now)
    if (problem) throw new Error(problem)
    body = {
      v: 3, request, secret, epoch: current.epoch,
      epochSecret: base64urlnopad.encode(current.secret), rotatedAt: current.rotatedAt,
      ...(desk ? { desk } : {}),
      ...(passed.length > 0 ? { passed: passed.map((e) => ({ epoch: e.epoch, secret: base64urlnopad.encode(e.secret), leftAt: e.leftAt })) } : {}),
    }
  } else {
    if (opts.approvedEpoch) throw new Error('a fresh epoch requires an owner-approved invitation')
    const ownExpiry = chain.length === 0
      ? Number.POSITIVE_INFINITY
      : Math.min(...chain.map((cert) => cert.expiresAt))
    const expiresAt = Math.min(
      ownExpiry,
      opts.now + (opts.delegationTtlSeconds ?? INVITATION_DELEGATION_TTL_SECONDS),
    )
    const next = issueInvitationDelegation(opts.invitation, roomId, opts.inviterSk, requester, expiresAt)
    body = {
      v: 2, request, secret, delegation: [...chain, next],
      ...(opts.epoch !== undefined && Number.isSafeInteger(opts.epoch) && opts.epoch >= 0 ? { epoch: opts.epoch } : {}),
    }
  }
  const pqEk = opts.pqEk !== undefined ? parsePqSealEk(opts.pqEk) : undefined
  if (opts.pqEk !== undefined && !pqEk) throw new Error('invalid ML-KEM-768 encapsulation key')
  const content = pqEk
    ? hybridSealTo(JSON.stringify(body), opts.inviterSk, requester, pqEk)
    : nip44.v2.encrypt(JSON.stringify(body), nip44.v2.utils.getConversationKey(opts.inviterSk, requester))
  return finalizeEvent(
    {
      kind: KINDS.INVITATION_GRANT,
      created_at: opts.now,
      tags: [
        ['d', deriveInvitationId(opts.invitation)],
        ['p', requester],
      ],
      content,
    },
    opts.inviterSk,
  )
}

export interface DecodeInvitationGrantOptions {
  invitation: RoomInvitation
  requesterSk: Uint8Array
  request: string
  now: number
  maxAgeSeconds?: number
  /** Ephemeral 64-byte ML-KEM-768 seed paired with the request's `pqEk`. */
  pqSeed?: Uint8Array
}

function openInvitationGrant(event: Event, opts: DecodeInvitationGrantOptions): {
  body: Record<string, unknown>; requester: string; secret: Uint8Array
} | null {
  if (event.kind !== KINDS.INVITATION_GRANT || !verifyEventUncached(event)) return null
  if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? INVITATION_MAX_AGE_SECONDS)) return null
  if (event.tags.find((t) => t[0] === 'd')?.[1] !== deriveInvitationId(opts.invitation)) return null
  const requester = getPublicKey(opts.requesterSk)
  const addressed = event.tags.find((t) => t[0] === 'p')?.[1]
  if (addressed === undefined || !hexEquals(addressed, requester)) return null
  const pqKeys = opts.pqSeed ? [{ pqSeed: opts.pqSeed }] : []
  const body = JSON.parse(openSealed(event.content, event.pubkey, opts.requesterSk, undefined, pqKeys)) as Record<string, unknown>
  if (typeof body.request !== 'string' || !hexEquals(body.request, opts.request) || typeof body.secret !== 'string') return null
  const secret = base64urlnopad.decode(body.secret)
  if (secret.length !== 32) return null
  return { body, requester, secret }
}

/**
 * Accept a fresh response whose delegation chain terminates at its event
 * signer, then retain the final requester hop so this member can become a
 * responder in turn. The chain always roots at the pubkey pinned in the
 * link; a bearer holder cannot nominate an authority of their own.
 */
export function decodeRoomAdmissionGrant(
  event: Event,
  opts: DecodeInvitationGrantOptions,
): RoomAdmission | null {
  try {
    if (opts.invitation.ownerApprovedRoom !== undefined) return null
    const opened = openInvitationGrant(event, opts)
    if (!opened) return null
    const { body, requester, secret } = opened
    if (body.v !== 2) return null
    if (!Array.isArray(body.delegation) || body.delegation.length === 0) return null
    if (!hexEquals(body.delegation[0]!.room, deriveRoom(secret).roomId)) return null
    const authority = verifyInvitationDelegation(opts.invitation, body.delegation, opts.now)
    if (authority === null || !hexEquals(authority, requester)) return null
    const issuer = body.delegation.at(-1)?.issuer
    if (issuer === undefined || !hexEquals(issuer, event.pubkey)) return null
    const admission: RoomAdmission = {
      secret,
      delegate: { delegateSk: opts.requesterSk, chain: body.delegation },
    }
    if (typeof body.epoch === 'number' && Number.isSafeInteger(body.epoch) && body.epoch >= 0) admission.epoch = body.epoch
    return admission
  } catch {
    return null
  }
}

/** Read a fresh key sent directly by the owner pinned in the link. */
export function decodeOwnerApprovedRoomAdmissionGrant(
  event: Event,
  opts: DecodeInvitationGrantOptions,
): OwnerApprovedRoomAdmission | null {
  try {
    const room = opts.invitation.ownerApprovedRoom
    if (room === undefined || !hexEquals(event.pubkey, opts.invitation.inviter)) return null
    const opened = openInvitationGrant(event, opts)
    if (!opened) return null
    const { body, secret } = opened
    if (body.v !== 3 || !hexEquals(deriveRoom(secret).roomId, room) ||
        body.delegation !== undefined || typeof body.epoch !== 'number' ||
        typeof body.epochSecret !== 'string' || typeof body.rotatedAt !== 'number') return null
    const epoch: OwnerApprovedRoomEpoch = { epoch: body.epoch, secret: base64urlnopad.decode(body.epochSecret), rotatedAt: body.rotatedAt }
    if (!validApprovedEpoch(epoch, secret, event.created_at)) return null
    // A desk this reader does not know is no desk it can use, as before.
    if (body.desk === 'authority') epoch.desk = 'authority'
    if (body.passed !== undefined) {
      const passed = readApprovedPassed(body.passed)
      if (passed === null || approvedPassedProblem(passed, epoch, event.created_at)) return null
      if (passed.length > 0) epoch.passed = passed
    }
    return { secret, epoch }
  } catch {
    return null
  }
}

/** Backward-compatible convenience for callers that only need the traffic
 * secret. New interactive clients should retain `decodeRoomAdmissionGrant`'s
 * delegate capability so the room does not depend on its creator staying. */
export function decodeInvitationGrant(
  event: Event,
  opts: DecodeInvitationGrantOptions,
): Uint8Array | null {
  return decodeRoomAdmissionGrant(event, opts)?.secret ?? null
}

export interface HostRoomInvitationOptions {
  transport: RelayTransport
  invitation: RoomInvitation
  inviterSk: Uint8Array
  roomSecret: Uint8Array
  /** Root-to-this-responder chain. Empty/absent only on the creator. */
  delegation?: InvitationDelegation[]
  now?: () => number
  /** Called after the injected transport acknowledges publication. This is
   * not proof that the guest received the grant or joined the room. */
  onAdmitted?: (device: string) => void
  /** The same publication acknowledgement, correlated to the request. */
  onGrantPublished?: (request: InvitationRequest) => void
  /** A publication attempt failed, or approval came after request expiry.
   * A valid retry may recover; no admission callback follows a failed send. */
  onGrantFailed?: (request: InvitationRequest, error: unknown) => void
  /** Called when the creator's durable retirement tombstone is heard. */
  onRetired?: () => void
  /** The epoch this responder is at, asked on every grant because it
   *  moves. Omit to say nothing, which a joiner treats as unknown. */
  epoch?: () => number
  /** Current key for an existing room after rotation. Requires explicit
   * approval and the root invitation key. */
  approvedEpoch?: () => OwnerApprovedRoomEpoch
  /**
   * Asked once per fresh signed request, when present. Return true to let the
   * request in, false to leave it unanswered: there is no refusal on the
   * wire, so a declined person sees the room not answer, which is the same
   * as nobody being home. A request is asked about once, whatever its
   * retries; a person who tries again with a fresh request is asked about
   * again. Absent, every request is granted, which is what a temporary
   * room's link has always meant.
   */
  admit?: (request: InvitationRequest) => boolean | Promise<boolean>
  /**
   * Wait a random time in this range, in milliseconds, before publishing
   * each grant, after `admit` when there is one. Absent, a grant goes out
   * as soon as it is decided, as it always has (or after
   * `DEFAULT_REPLY_DELAY_MS` when `coordinate` is set). For a device that
   * answers automatically: an instant answer under the same key tells
   * whoever holds the link when that device is online.
   */
  grantDelayMs?: ReplyDelayRange
  /**
   * Several of the room's devices answer the same link: wait first, and
   * stand down if another responder's grant to the same requester appears
   * during the wait, so normally one device answers. Waits
   * `grantDelayMs`, default `[500, 2000]`. A grant is seen by its public
   * tags only, so anyone holding the link could post a false one; this
   * responder stands down at most once per request, and answers the
   * requester's next retry. Absent or false, nothing changes and no extra
   * subscription is opened.
   */
  coordinate?: boolean
  /** For tests: a source of numbers in [0, 1). Default `Math.random`. */
  random?: () => number
  /** For tests: how the wait is timed. Default `setTimeout`. */
  schedule?: ReplySchedule
}

export interface EncodeInvitationRetirementOptions {
  invitation: RoomInvitation
  /** Only the root inviter may retire a link. Delegates never receive this
   * key, which stops one room member disabling admission for everybody. */
  inviterSk: Uint8Array
  now: number
  /** The room itself was ended, not just this link replaced. Additive: a
   * reader that predates it still sees an ordinary retirement. */
  ended?: boolean
  /** The ended room self-destructs: every device deletes what it wrote and
   * forgets the room. Only beside `ended`, else it throws. Unlike the
   * invitation's own flag this content is not encrypted: it says no more
   * than `ended` does about a link nobody outside the room can name.
   * Omitted or false, the event is byte-identical to 0.8.0's. */
  destruct?: boolean
  /** A conference room's end, in unix seconds: the tombstone carries the
   * same NIP-40 expiration as the invitation it retires, and lapses with it. */
  endsAt?: number
}

/** What a joiner is told when a link was retired because its room ended. */
export const ROOM_ENDED_MESSAGE = 'this room was ended by the person who started it'

/** Make a permanent tombstone for one invitation rendezvous. */
export function encodeInvitationRetirement(opts: EncodeInvitationRetirementOptions): Event {
  require32(opts.inviterSk, 'inviter secret key')
  if (!hexEquals(getPublicKey(opts.inviterSk), opts.invitation.inviter)) {
    throw new Error('only the root inviter can retire an invitation')
  }
  if (opts.destruct && !opts.ended) throw new Error('only an ended room can self-destruct')
  return finalizeEvent(
    {
      kind: KINDS.INVITATION_RETIREMENT,
      created_at: opts.now,
      tags: withExpiration([['d', deriveInvitationId(opts.invitation)]], opts.endsAt),
      content: JSON.stringify(opts.ended ? (opts.destruct ? { v: 1, ended: true, destruct: true } : { v: 1, ended: true }) : { v: 1 }),
    },
    opts.inviterSk,
  )
}

/** A valid tombstone never expires: invitation ids are random and unique,
 * and a retired bearer must not become usable again after a timeout. */
export function decodeInvitationRetirement(event: Event, invitation: RoomInvitation): boolean {
  return decodeInvitationRetirementNotice(event, invitation) !== undefined
}

/** A valid retirement, whether it says the room was ended, and whether the
 * ended room self-destructs (`destruct`, believed only beside `ended`).
 * Undefined for anything that is not a valid retirement of this invitation. */
export function decodeInvitationRetirementNotice(event: Event, invitation: RoomInvitation): { ended: boolean; destruct?: true } | undefined {
  try {
    if (event.kind !== KINDS.INVITATION_RETIREMENT) return undefined
    if (!verifyEventUncached(event)) return undefined
    if (!hexEquals(event.pubkey, invitation.inviter)) return undefined
    if (event.tags.find((tag) => tag[0] === 'd')?.[1] !== deriveInvitationId(invitation)) return undefined
    const body = JSON.parse(event.content) as { v?: unknown; ended?: unknown; destruct?: unknown }
    if (body.v !== 1) return undefined
    return body.ended === true && body.destruct === true ? { ended: true, destruct: true } : { ended: body.ended === true }
  } catch {
    return undefined
  }
}

/** The error a joiner rejects with on a retirement. */
export function retirementError(notice: { ended: boolean }): Error {
  return new Error(notice.ended ? ROOM_ENDED_MESSAGE : 'this room invitation has been retired')
}

/**
 * Auto-admit anybody holding this link while this admitted member is online.
 *
 * Closing the returned handle stops this responder. People
 * already admitted necessarily retain the room secret they were given; link
 * rotation is not member revocation and the UI must never claim that it is.
 */
export function hostRoomInvitation(opts: HostRoomInvitationOptions): { close(): void } {
  require32(opts.roomSecret, 'room secret')
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))
  const delegation = opts.delegation ?? []
  const room = opts.invitation.ownerApprovedRoom
  if (room !== undefined && (!opts.admit || !opts.approvedEpoch || opts.epoch || delegation.length)) {
    throw new Error('serving a rotated room key requires the owner and explicit approval')
  }
  if (room !== undefined && !hexEquals(deriveRoom(opts.roomSecret).roomId, room)) throw new Error('owner-approved invitation names another room')
  if (room === undefined && opts.approvedEpoch) throw new Error('a fresh epoch requires an owner-approved invitation')
  const authority = verifyInvitationDelegation(opts.invitation, delegation, now())
  if (authority === null || !hexEquals(getPublicKey(opts.inviterSk), authority)) {
    throw new Error('responder is not delegated for invitation')
  }
  if (delegation.length > 0 && !hexEquals(delegation[0]!.room, deriveRoom(opts.roomSecret).roomId)) {
    throw new Error('delegation names another room')
  }
  const responder = getPublicKey(opts.inviterSk)
  const invitationId = deriveInvitationId(opts.invitation)
  // Keep each live decision, including refusals and pending approval, until
  // its authenticated request expires. Evicting a live entry could re-prompt
  // or mint fresh authority for the same signed request.
  const requests = new Map<string, { createdAt: number; idle(): boolean; retry(): void }>()
  const delayRange = opts.grantDelayMs ?? (opts.coordinate ? DEFAULT_REPLY_DELAY_MS : undefined)
  const random = opts.random ?? Math.random
  const schedule = opts.schedule ?? defaultReplySchedule
  /** Grants waiting out their delay, each as how to cancel it. */
  const waits = new Set<() => void>()
  /** Requesting devices another responder's grant was seen for since their
   *  request reached this one. Only with `coordinate`. */
  const grantSeen = new Set<string>()
  const bound = (set: Set<string>): void => {
    if (set.size > 256) set.delete(set.values().next().value!)
  }
  let closed = false
  let unsubRequests = () => {}
  let unsubRetirement = () => {}
  let unsubGrants = () => {}
  const close = (): void => {
    if (closed) return
    closed = true
    for (const cancel of waits) cancel()
    waits.clear()
    requests.clear()
    grantSeen.clear()
    unsubRequests()
    unsubRetirement()
    unsubGrants()
  }

  // Subscribe to the durable tombstone before accepting requests. Real
  // relays replay stored regular events, so a responder returning from an
  // offline spell retires itself before it can keep an old link alive.
  unsubRetirement = opts.transport.subscribe(
    [{ kinds: [KINDS.INVITATION_RETIREMENT], '#d': [invitationId], authors: [opts.invitation.inviter] }],
    (event) => {
      if (!decodeInvitationRetirement(event, opts.invitation)) return
      close()
      opts.onRetired?.()
    },
  )
  if (closed) {
    unsubRetirement()
    return { close }
  }

  if (opts.coordinate) {
    unsubGrants = opts.transport.subscribe(
      [{ kinds: [KINDS.INVITATION_GRANT], '#d': [invitationId] }],
      (event) => {
        if (closed || hexEquals(event.pubkey, responder)) return
        const to = event.tags.find((t) => t[0] === 'p')?.[1]
        if (to === undefined || !/^[0-9a-f]{64}$/i.test(to)) return
        grantSeen.add(normaliseHex(to))
        bound(grantSeen)
      },
    )
  }

  unsubRequests = opts.transport.subscribe(
    [{ kinds: [KINDS.INVITATION_REQUEST], '#d': [invitationId], '#p': [opts.invitation.inviter] }],
    (event) => {
      if (closed) return
      const request = decodeInvitationRequest(event, { invitation: opts.invitation, now: now() })
      // Some relays incorrectly retain and replay ephemeral requests. A newly
      // admitted delegate must not answer the request that admitted itself.
      if (!request || hexEquals(request.device, responder)) return
      const existing = requests.get(request.request)
      if (existing) { existing.retry(); return }
      const at = now()
      for (const [id, state] of requests) {
        if (state.idle() && at - state.createdAt > INVITATION_MAX_AGE_SECONDS) requests.delete(id)
      }
      // Saturation refuses new work rather than forgetting a live decision.
      if (requests.size >= 256) return
      let approved = !opts.admit
      let deciding = !approved
      let busy = false
      let stoodDown = false
      let acknowledged = false
      let grant: Event | undefined
      const state = { createdAt: event.created_at, idle: () => !deciding && !busy, retry: () => { if (approved && !busy) grantLater() } }
      requests.set(request.request, state)
      grantSeen.delete(normaliseHex(request.device))
      const current = (): boolean => !closed && requests.get(request.request) === state
      const fresh = (): boolean => {
        if (!current()) return false
        if (!decodeInvitationRequest(event, { invitation: opts.invitation, now: now() })) {
          try { opts.onGrantFailed?.(request, new Error('the invitation request expired before admission')) } catch { /* Observer only. */ }
          return false
        }
        // Reusing a signed grant must not extend the responder's authority.
        const authority = verifyInvitationDelegation(opts.invitation, delegation, now())
        if (authority === null || !hexEquals(authority, responder)) { close(); return false }
        return true
      }
      const grantNow = (): void => {
        if (!fresh()) { busy = false; return }
        try {
          grant ??= encodeInvitationGrant({
            invitation: opts.invitation,
            inviterSk: opts.inviterSk,
            requester: request.device,
            request: request.request,
            roomSecret: opts.roomSecret,
            now: now(),
            delegation,
            ...(request.pqEk ? { pqEk: request.pqEk } : {}),
            ...(opts.epoch ? { epoch: opts.epoch() } : {}),
            ...(opts.approvedEpoch ? { approvedEpoch: opts.approvedEpoch() } : {}),
          })
        } catch {
          // Expired or maximum-depth authority is no authority. Subscription
          // callbacks must never throw and take the caller's relay loop down.
          close()
          return
        }
        // The first ephemeral grant may precede the guest's subscription.
        // A retry sends this exact envelope, never new delegation or approval.
        Promise.resolve()
          .then(async () => {
            if (!fresh()) return
            await opts.transport.publish(grant!)
            if (!current() || acknowledged) return
            acknowledged = true
            // Observer acknowledgement is once per request, not per retry.
            try { opts.onGrantPublished?.(request) } catch { /* Observer only. */ }
            try { opts.onAdmitted?.(request.device) } catch { /* Observer only. */ }
          })
          .catch(error => {
            if (current()) {
              try { opts.onGrantFailed?.(request, error) } catch { /* Observer only. */ }
            }
          })
          .finally(() => { busy = false })
      }
      const grantAfterWait = (): void => {
        if (!fresh()) { busy = false; return }
        if (opts.coordinate && grantSeen.has(normaliseHex(request.device)) && !stoodDown) {
          // Stand down at most once. The retry retains the original approval.
          stoodDown = true
          busy = false
          return
        }
        grantNow()
      }
      const grantLater = (): void => {
        if (!current() || busy) return
        busy = true
        const delay = delayRange ? replyDelay(delayRange, random) : 0
        if (delay === 0) { grantAfterWait(); return }
        if (waits.size >= 256) { busy = false; return }
        let cancel = (): void => {}
        let done = false
        cancel = schedule(() => { done = true; waits.delete(cancel); grantAfterWait() }, delay)
        if (!done) waits.add(cancel)
      }
      if (approved) { grantLater(); return }
      // Pending and declined decisions stay cached. Duplicates cannot ask
      // again, race approval, or publish before the original decision.
      Promise.resolve()
        .then(() => current() ? opts.admit!(request) : false)
        .then((yes) => { deciding = false; if (yes && current()) { approved = true; grantLater() } })
        .catch(() => { deciding = false })
    },
  )
  return { close }
}

export interface RequestRoomAdmissionOptions {
  transport: RelayTransport
  invitation: RoomInvitation
  requesterSk?: Uint8Array
  now?: () => number
  timeoutMs?: number
  retryMs?: number
  /** Carried in the request for a host who asks before letting people in. */
  name?: string
  participant?: string
  /** Optional proof of the claimed account, made by this matching identity.
   *  A signer error is a failed request, never a switch to another account. */
  identity?: ParticipantIdentity
  signal?: AbortSignal
  /** Use an ephemeral ML-KEM-768 keypair for 0-RTT hybrid PQ grant sealing. Default `true`. */
  pq?: boolean
}

/** Resolve the room and a bounded responder delegation. Anonymous requests
 * need no account. Supplying an identity signs a proof for this request; its
 * signer may ask the person to approve. Retaining the delegation removes the
 * creator as an availability dependency for the next arrival. */
export function requestRoomAdmissionCapability(opts: RequestRoomAdmissionOptions): Promise<RoomAdmission> {
  if (opts.invitation.ownerApprovedRoom !== undefined) return Promise.reject(new Error('this room requires owner-approved admission'))
  return requestInvitationGrant(opts, (event, keys) => {
    const admission = decodeRoomAdmissionGrant(event, keys)
    if (!admission) return null
    // The delegate retains its own key when the request erases its copy.
    return { ...admission, delegate: { ...admission.delegate, delegateSk: admission.delegate.delegateSk.slice() } }
  })
}

export function requestOwnerApprovedRoomAdmission(opts: RequestRoomAdmissionOptions): Promise<OwnerApprovedRoomAdmission> {
  if (opts.invitation.ownerApprovedRoom === undefined) return Promise.reject(new Error('this link does not request owner approval'))
  return requestInvitationGrant(opts, decodeOwnerApprovedRoomAdmissionGrant)
}

function requestInvitationGrant<T>(
  opts: RequestRoomAdmissionOptions,
  decode: (event: Event, options: DecodeInvitationGrantOptions) => T | null,
): Promise<T> {
  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))
  return new Promise<T>((resolve, reject) => {
    let settled = false
    let ownedKey: Uint8Array | undefined
    const ephemeralPq = opts.pq !== false ? generatePqSealKey() : undefined
    let request: Event | undefined
    let retry: ReturnType<typeof setInterval> | undefined
    let expiry: ReturnType<typeof setTimeout> | undefined
    let unsub = () => {}

    function finish(settle: () => void): void {
      if (settled) return
      settled = true
      if (retry !== undefined) clearInterval(retry)
      if (expiry !== undefined) clearTimeout(expiry)
      opts.signal?.removeEventListener('abort', abort)
      try { unsub() } catch { /* A broken observer cannot keep the request live. */ }
      ownedKey?.fill(0)
      ephemeralPq?.seed.fill(0)
      settle()
    }
    function abort(): void {
      const error = new Error('invitation request cancelled')
      error.name = 'AbortError'
      finish(() => reject(error))
    }
    function ask(): void {
      if (!settled && request) {
        // Keep the same signed request on retries; a late publish result
        // never revives a cancelled or expired exchange.
        try { void opts.transport.publish(request).catch(() => {}) } catch { /* Retried within the same deadline. */ }
      }
    }

    try {
      if (opts.signal?.aborted) { abort(); return }
      const requestedTimeout = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, retryMs = opts.retryMs ?? DEFAULT_RETRY_MS
      if (!Number.isFinite(requestedTimeout) || requestedTimeout <= 0 || !Number.isFinite(retryMs) || retryMs <= 0) throw new Error('invalid invitation request timing')
      const participant = opts.participant === undefined
        ? (opts.identity ? requirePubkey(opts.identity.pubkey) : undefined)
        : requirePubkey(opts.participant)
      if (opts.identity && (!participant || !hexEquals(requirePubkey(opts.identity.pubkey), participant))) throw new Error('invitation account does not match the requested participant')
      // Clone caller-owned keys before asynchronous signing, and erase only
      // our copy on every outcome. The caller retains ownership of its key.
      if (opts.requesterSk) require32(opts.requesterSk, 'requester secret key')
      ownedKey = opts.requesterSk?.slice() ?? generateSecretKey()
      const requester = getPublicKey(ownedKey), invitationId = deriveInvitationId(opts.invitation), requestedAt = now()
      if (!Number.isSafeInteger(requestedAt) || requestedAt < 0) throw new Error('invalid invitation request time')
      // Signing and relay waiting share one deadline, no longer than the
      // request's authenticated freshness window. Approval does not renew it.
      expiry = setTimeout(() => finish(() => reject(new Error(opts.identity && !request
        ? 'the account did not finish signing the invitation request'
        : 'the room is not answering this invitation'))), Math.min(requestedTimeout, INVITATION_MAX_AGE_SECONDS * 1000))
      opts.signal?.addEventListener('abort', abort, { once: true })
      if (opts.signal?.aborted) { abort(); return }
      unsub = opts.transport.subscribe([
        { kinds: [KINDS.INVITATION_GRANT], '#d': [invitationId], '#p': [requester] },
        { kinds: [KINDS.INVITATION_RETIREMENT], '#d': [invitationId], authors: [opts.invitation.inviter] },
      ], event => {
        if (settled) return
        const retired = decodeInvitationRetirementNotice(event, opts.invitation)
        if (retired) { finish(() => reject(retirementError(retired))); return }
        if (!request) return
        const declined = decodeInvitationDecline(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })
        if (declined) { finish(() => reject(new InvitationDeclinedError())); return }
        const admission = decode(event, {
          invitation: opts.invitation,
          requesterSk: ownedKey!,
          request: request.id,
          now: now(),
          ...(ephemeralPq ? { pqSeed: ephemeralPq.seed } : {}),
        })
        if (admission !== null) finish(() => resolve(admission))
      })
      if (settled) { unsub(); return }
      const prepare = async (): Promise<void> => {
        const accountProof = opts.identity ? await encodeInvitationAccountProof({ invitation: opts.invitation, device: requester, identity: opts.identity, now: requestedAt }) : undefined
        if (settled) return
        const at = now()
        if (!Number.isSafeInteger(at) || Math.abs(at - requestedAt) > INVITATION_MAX_AGE_SECONDS) throw new Error('the invitation request expired while signing')
        request = encodeInvitationRequest({ invitation: opts.invitation, requesterSk: ownedKey!, now: requestedAt,
          ...(ephemeralPq ? { pqEk: ephemeralPq.ek } : {}),
          ...(opts.name !== undefined ? { name: opts.name } : {}), ...(participant !== undefined ? { participant } : {}),
          ...(accountProof ? { accountProof } : {}) })
        retry = setInterval(ask, retryMs)
        ask()
      }
      void prepare().catch(error => finish(() => reject(error)))
    } catch (error) { finish(() => reject(error)) }
  })
}

/** Compatibility wrapper for non-interactive consumers. It joins correctly,
 * but discards the ability to keep the link available for somebody else. */
export async function requestRoomAdmission(opts: RequestRoomAdmissionOptions): Promise<Uint8Array> {
  return (await requestRoomAdmissionCapability(opts)).secret
}

/** Every wire-format literal this module owns (each one a kithmoot protocol string), frozen for
 *  `src/labels.test.ts`, which checks each module against its own exported
 *  list rather than scanning file text for matching comments. Pure data -
 *  adding this export changes no runtime behaviour. */
export const INVITATION_LABELS = [
  "kithmoot/v2/invitation-account-proof",
  "kithmoot/v2/invitation-delegation:",
  "kithmoot/v2/invitation-id",
  "kithmoot/v2/invitation-request-key",
  "kithmoot/v8/invitation-id",
  "kithmoot/v8/invitation-request-key",
] as const
