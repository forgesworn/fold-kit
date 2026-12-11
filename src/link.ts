import { base64urlnopad } from '@scure/base'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { parseRoomPolicy } from './room.js'
import { roomInvitation } from './invitation.js'
import { sanitiseDisplayName } from './display-name.js'
import type { RoomInvitation } from './invitation.js'
import type { RoomPolicy } from './types.js'
import { assertNetworkHintBounds, MAX_RELAY_HINTS, safeIceUrls, safeRelayUrls } from './network-hints.js'
import { assertTorRoomTransport, normaliseTorRelayUrl } from './tor-relays.js'

export { safeIceUrls, safeRelayUrls } from './network-hints.js'

/** A normal room link is small enough for a QR code. This generous ceiling
 * stops a fragment from becoming an unbounded base64/JSON allocation. */
export const MAX_ROOM_LINK_FRAGMENT_LENGTH = 16_384

/**
 * Everything a room link carries, whichever version it is.
 *
 * The app has always written its own envelope around the library's join
 * payload - relay hints, ICE hints, a pairing code - and read it back with
 * a hand of helpers in the page. An agent joining from a Node process needs
 * to read exactly the same link a person was sent, so the envelope is a
 * library concern from here on: one parser, shared by the page and by
 * anything else that is handed a link.
 *
 * Exactly one of `invitation` (live, stored, delegated or owner-approved)
 * and `secret` (legacy version 1, the room traffic secret) is present.
 */
export interface RoomLink {
  /** Live or stored invitation. */
  invitation?: RoomInvitation
  /** Version 1: the room traffic secret, in the link. Legacy. */
  secret?: Uint8Array
  /** Relay hints. Empty means the reader's defaults. */
  relays: string[]
  /** STUN/TURN hints. Empty means the reader's defaults. */
  iceUrls: string[]
  /** The room's admission rule, when it has one. */
  policy?: RoomPolicy
  /** A one-off pairing code, on a link that adds a device. Never a key. */
  pairingCode?: Uint8Array
  /**
   * What the room is called, when whoever made the link gave it a name.
   *
   * A label for people, on the same terms as a display name: self-asserted,
   * bounded by `sanitiseDisplayName`, and never load-bearing. It rides in
   * the link because the link is the one thing every member of a room was
   * handed, so a room a person is in on three devices is called the same
   * thing on all of them. Absent when nobody named it.
   */
  name?: string
}

/** The fragment payload as written. Field names are short because the
 *  whole link has to fit in a QR code. */
interface RoomLinkPayload {
  v?: 2 | 3 | 5 | 8
  s?: string
  j?: string
  h?: string
  /** Version 5: the room's authority, when the link's inviter is not it. */
  o?: unknown
  /** Version 8: the room id given access under the fresh key. */
  m?: unknown
  r?: unknown
  i?: unknown
  a?: unknown
  c?: string
  n?: unknown
}

/** Tor links use the ordinary envelope with an explicitly selected onion route. */
export interface RoomLinkOptions { profile?: 'direct' | 'tor' }

function linkHints(relays: unknown, ice: unknown, options?: RoomLinkOptions): Pick<RoomLink, 'relays' | 'iceUrls'> {
  assertNetworkHintBounds(relays, ice)
  if (options?.profile !== 'tor') return { relays: safeRelayUrls(relays), iceUrls: safeIceUrls(ice) }
  if (!Array.isArray(relays) || relays.some(url => typeof url !== 'string')) throw new Error('Tor-only room relay hints are invalid')
  if (ice !== undefined && (!Array.isArray(ice) || ice.length !== 0)) {
    throw new Error('Tor-only mode disables direct media, STUN and TURN')
  }
  return { relays: assertTorRoomTransport(relays, []), iceUrls: [] }
}

function hasOnlyOnionRelays(relays: unknown): boolean {
  return Array.isArray(relays) && relays.length > 0 && relays.length <= MAX_RELAY_HINTS &&
    relays.every(relay => {
      if (typeof relay !== 'string') return false
      try { return Boolean(normaliseTorRelayUrl(relay)) } catch { return false }
    })
}

/**
 * Read a room link. Throws on a link that does not parse, and on one that
 * carries an admission rule it cannot read - a dropped rule is an open
 * room, and failing open is the mistake carrying the rule was meant to
 * prevent.
 */
export function parseRoomLink(url: string, options?: RoomLinkOptions): RoomLink {
  const hash = new URL(url).hash.slice(1)
  if (!hash) throw new Error('join URL has no fragment')
  if (hash.length > MAX_ROOM_LINK_FRAGMENT_LENGTH) throw new Error('join URL fragment is too large')
  let payload: RoomLinkPayload
  try {
    payload = JSON.parse(new TextDecoder().decode(base64urlnopad.decode(hash))) as RoomLinkPayload
  } catch {
    throw new Error('join URL fragment is not valid')
  }
  if (typeof payload !== 'object' || payload === null) throw new Error('join URL fragment is not valid')
  if (payload.v !== undefined && payload.v !== 2 && payload.v !== 3 && payload.v !== 5 && payload.v !== 8) {
    throw new Error('join URL uses an unsupported version')
  }
  if (payload.v === 8 && (typeof payload.m !== 'string' || !HEX64.test(payload.m) ||
      payload.s !== undefined || payload.o !== undefined || payload.c !== undefined)) {
    throw new Error('join URL carries a malformed owner-approved invitation')
  }
  if (options?.profile !== 'tor' && hasOnlyOnionRelays(payload.r)) {
    throw new Error('Open this invitation in a Tor-only room.')
  }
  const link: RoomLink = linkHints(payload.r, payload.i, options)
  const policy = parseRoomPolicy(payload.a)
  if (policy) link.policy = policy
  // Sanitised on the way in like a display name, because a link is text a
  // stranger wrote and a room name lands in the same places a name does.
  const name = sanitiseDisplayName(typeof payload.n === 'string' ? payload.n : undefined)
  if (name !== undefined) link.name = name
  if (typeof payload.c === 'string') {
    try {
      link.pairingCode = hexToBytes(payload.c)
    } catch {
      throw new Error('join URL carries a malformed pairing code')
    }
  }

  if (payload.v === 2 || payload.v === 3 || payload.v === 5 || payload.v === 8) {
    if (typeof payload.j !== 'string' || typeof payload.h !== 'string') {
      throw new Error('join URL carries a malformed invitation')
    }
    let bearer: Uint8Array
    try {
      bearer = base64urlnopad.decode(payload.j)
    } catch {
      throw new Error('join URL carries a malformed invitation')
    }
    link.invitation = roomInvitation(bearer, payload.h, payload.v === 3)
    if (payload.v === 5) link.invitation.authority = readLinkAuthority(payload.o, link.invitation.inviter)
    if (payload.v === 8) link.invitation.ownerApprovedRoom = (payload.m as string).toLowerCase()
    return link
  }

  if (typeof payload.s !== 'string') throw new Error('join URL carries neither an invitation nor a secret')
  let secret: Uint8Array
  try {
    secret = base64urlnopad.decode(payload.s)
  } catch {
    throw new Error('join URL carries a malformed secret')
  }
  if (secret.length !== 32) throw new Error('join URL carries a malformed secret')
  link.secret = secret
  return link
}

/** Write a room link, in the same envelope the app writes. */
export function encodeRoomLink(base: string, link: RoomLink, options?: RoomLinkOptions): string {
  const { relays, iceUrls } = linkHints(link.relays, link.iceUrls, options)
  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined
  const ownerApprovedRoom = link.invitation?.ownerApprovedRoom
  if (ownerApprovedRoom !== undefined && (!HEX64.test(ownerApprovedRoom) || link.invitation?.authority !== undefined ||
      link.invitation?.persistent || link.secret || link.pairingCode)) {
    throw new Error('join URL carries a malformed owner-approved invitation')
  }
  const payload: RoomLinkPayload & { r: string[]; i: string[] } = link.invitation
    ? {
        v: ownerApprovedRoom !== undefined ? 8 : authority ? 5 : link.invitation.persistent ? 3 : 2,
        j: base64urlnopad.encode(link.invitation.bearer), h: link.invitation.inviter,
        ...(authority ? { o: authority } : {}),
        ...(ownerApprovedRoom !== undefined ? { m: ownerApprovedRoom.toLowerCase() } : {}),
        r: relays, i: iceUrls,
      }
    : { s: base64urlnopad.encode(link.secret ?? invalid()), r: relays, i: iceUrls }
  if (link.policy) payload.a = link.policy
  if (link.pairingCode) payload.c = bytesToHex(link.pairingCode)
  // Written only when there is one, so a link to an unnamed room is
  // byte-identical to one written before rooms had names.
  const name = sanitiseDisplayName(link.name)
  if (name !== undefined) payload.n = name
  const fragment = base64urlnopad.encode(new TextEncoder().encode(JSON.stringify(payload)))
  if (fragment.length > MAX_ROOM_LINK_FRAGMENT_LENGTH) throw new Error('room link fragment is too large')
  return `${base}#${fragment}`
}

function invalid(): never {
  throw new Error('a room link needs an invitation or a secret')
}

const HEX64 = /^[0-9a-f]{64}$/i

/**
 * A version 5 link's `o`: 32-byte hex, and not the link's own inviter, since
 * a link whose inviter is the authority is written as version 2. Anything
 * else is a malformed link, refused, so there is one way to write each link.
 */
function readLinkAuthority(raw: unknown, inviter: string): string {
  if (typeof raw !== 'string' || !HEX64.test(raw)) throw new Error('join URL carries a malformed invitation')
  const authority = raw.toLowerCase()
  if (authority === inviter.toLowerCase()) throw new Error('join URL carries a malformed invitation')
  return authority
}

/**
 * The authority a link writes as `o`, or undefined for a link whose inviter
 * is the room's authority, which stays version 2 or 3 byte for byte. A
 * member's link only ever asks: a group link that admits by itself is the
 * authority's to make, so naming another authority on one throws.
 */
function writtenLinkAuthority(invitation: RoomInvitation): string | undefined {
  if (invitation.authority === undefined || invitation.authority.toLowerCase() === invitation.inviter.toLowerCase()) return undefined
  if (!HEX64.test(invitation.authority)) throw new Error('room authority must be 32-byte hex')
  if (invitation.persistent) throw new Error('a group link cannot name another authority')
  return invitation.authority.toLowerCase()
}
