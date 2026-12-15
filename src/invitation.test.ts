import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@noble/hashes/utils'
import { base64urlnopad } from '@scure/base'
import { nip44 } from 'nostr-tools'
import { finalizeEvent, generateSecretKey, getPublicKey, type Event } from 'nostr-tools/pure'
import { SimRelay, SimTransport } from '../test/sim-relay.js'
import { KINDS } from './kinds.js'
import type { RelayTransport } from './transport.js'
import {
  createRoomInvitation,
  decodeInvitationGrant,
  decodeOwnerApprovedRoomAdmissionGrant,
  decodeRoomAdmissionGrant,
  decodeInvitationRequest,
  deriveInvitationId,
  encodeInvitationGrant,
  encodeInvitationRequest,
  encodeInvitationRetirement,
  decodeInvitationRetirement,
  decodeInvitationRetirementNotice,
  ROOM_ENDED_MESSAGE,
  hostRoomInvitation,
  requestRoomAdmission,
  requestRoomAdmissionCapability,
  requestOwnerApprovedRoomAdmission,
  roomInvitation,
  verifyInvitationDelegation,
} from './invitation.js'
import { deriveRoom } from './room.js'
import { deriveEpoch, HISTORY_WINDOW_SECONDS, type LeftEpoch } from './epoch.js'

const NOW = 1_800_000_000
const now = () => NOW

describe('room invitations', () => {
  it('requires explicit approval before serving a rotated room key', () => {
    const host = createRoomInvitation()
    const invitation = { ...host.invitation, ownerApprovedRoom: '34'.repeat(32) }
    const transport = new SimTransport(new SimRelay())
    try {
      expect(() => hostRoomInvitation({
        ...host, invitation, transport, roomSecret: new Uint8Array(32).fill(3), now,
      })).toThrow(/explicit approval/)
    } finally {
      transport.close()
    }
  })

  it('creates an unlinkable bearer and a matching one-use inviter key', () => {
    const a = createRoomInvitation()
    const b = createRoomInvitation()

    expect(a.invitation.bearer).toHaveLength(32)
    expect(a.inviterSk).toHaveLength(32)
    expect(a.invitation.inviter).toBe(getPublicKey(a.inviterSk))
    expect(deriveInvitationId(a.invitation)).toMatch(/^[0-9a-f]{64}$/)
    expect(deriveInvitationId(a.invitation)).not.toBe(deriveInvitationId(b.invitation))
  })

  it('rejects malformed capabilities at the URL boundary', () => {
    expect(() => roomInvitation(new Uint8Array(16), 'a'.repeat(64))).toThrow(/32 bytes/)
    expect(() => roomInvitation(new Uint8Array(32), 'not-a-pubkey')).toThrow(/pubkey/)
  })
})

describe('owner-approved room admission', () => {
  const secret = new Uint8Array(32).fill(10)
  const room = deriveRoom(secret)
  const epoch = { epoch: 1, secret: new Uint8Array(32).fill(11), rotatedAt: NOW - 30 }

  it('delivers the new key for the same room only after approval', async () => {
    const { invitation: ordinary, inviterSk } = createRoomInvitation()
    const invitation = { ...ordinary, ownerApprovedRoom: room.roomId }
    const relay = new SimRelay()
    const hostTransport = new SimTransport(relay)
    const guestTransport = new SimTransport(relay)
    const memberKey = generateSecretKey()
    const approve = getPublicKey(memberKey)
    const asked: string[] = []
    const host = hostRoomInvitation({
      transport: hostTransport, invitation, inviterSk, roomSecret: secret, now,
      approvedEpoch: () => epoch,
      admit: request => { asked.push(request.device); return request.device === approve },
    })
    try {
      const admission = await requestOwnerApprovedRoomAdmission({
        transport: guestTransport, invitation, requesterSk: memberKey, now, timeoutMs: 800,
      })
      expect(admission).toEqual({ secret, epoch })
      expect(deriveRoom(admission.secret).roomId).toBe(room.roomId)
      expect(deriveEpoch(admission.epoch).id).not.toBe(room.roomId)
      await expect(requestOwnerApprovedRoomAdmission({
        transport: guestTransport, invitation, now, timeoutMs: 150,
      })).rejects.toThrow(/not answering/)
      expect(asked).toHaveLength(2)
      expect(asked[0]).toBe(approve)
      expect(asked[1]).not.toBe(approve)
    } finally {
      host.close()
      hostTransport.close()
      guestTransport.close()
    }
  })

  it('binds the approved epoch to the root, room, requester and live request', () => {
    const { invitation: ordinary, inviterSk } = createRoomInvitation()
    const invitation = { ...ordinary, ownerApprovedRoom: room.roomId }
    const requesterSk = generateSecretKey()
    const request = encodeInvitationRequest({ invitation, requesterSk, now: NOW })
    const options = { invitation, requesterSk, request: request.id, now: NOW }
    const grantOptions = {
      invitation, inviterSk, requester: getPublicKey(requesterSk), request: request.id, roomSecret: secret, now: NOW, approvedEpoch: epoch,
    }
    const grant = encodeInvitationGrant(grantOptions)

    expect(deriveInvitationId(invitation)).not.toBe(deriveInvitationId(ordinary))
    expect(decodeInvitationRequest(request, { invitation: ordinary, now: NOW })).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, options)).toEqual({ secret, epoch })
    expect(decodeRoomAdmissionGrant(grant, options)).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { ...options, invitation: ordinary })).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { ...options, invitation: { ...invitation, inviter: getPublicKey(generateSecretKey()) } })).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { ...options, requesterSk: generateSecretKey() })).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { ...options, request: 'ab'.repeat(32) })).toBeNull()
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { ...options, now: NOW + 91 })).toBeNull()
    expect(() => encodeInvitationGrant({ ...grantOptions, roomSecret: new Uint8Array(32).fill(61) })).toThrow(/another room/)
    expect(() => encodeInvitationGrant({ ...grantOptions, approvedEpoch: { ...epoch, secret } })).toThrow(/fresh epoch/)
    expect(() => encodeInvitationGrant({ ...grantOptions, approvedEpoch: { ...epoch, epoch: 0 } })).toThrow(/fresh epoch/)
  })
})

describe('an owner-approved grant from a keeper desk', () => {
  const secret = new Uint8Array(32).fill(10)
  const room = deriveRoom(secret)
  const DAY = 86_400
  const rotatedAt = NOW - 10 * DAY
  const passed: LeftEpoch[] = [
    { epoch: 1, secret: new Uint8Array(32).fill(21), leftAt: NOW - 6 * DAY },
    { epoch: 2, secret: new Uint8Array(32).fill(22), leftAt: NOW - DAY },
  ]
  const current = { epoch: 3, secret: new Uint8Array(32).fill(23), rotatedAt, desk: 'authority' as const, passed }
  const b64 = (bytes: Uint8Array) => base64urlnopad.encode(bytes)
  const wire = (list: LeftEpoch[]) => list.map((e) => ({ epoch: e.epoch, secret: b64(e.secret), leftAt: e.leftAt }))

  function setup() {
    const { invitation: ordinary, inviterSk } = createRoomInvitation()
    const invitation = { ...ordinary, ownerApprovedRoom: room.roomId }
    const requesterSk = generateSecretKey()
    const requester = getPublicKey(requesterSk)
    const request = encodeInvitationRequest({ invitation, requesterSk, now: NOW })
    const decode = { invitation, requesterSk, request: request.id, now: NOW }
    const encode = { invitation, inviterSk, requester, request: request.id, roomSecret: secret, now: NOW }
    const base = { v: 3, request: request.id, secret: b64(secret), epoch: current.epoch, epochSecret: b64(current.secret), rotatedAt }
    /** The grant's plaintext body, as the requester reads it. */
    const body = (event: Event) => JSON.parse(nip44.v2.decrypt(event.content, nip44.v2.utils.getConversationKey(requesterSk, event.pubkey)))
    /** A grant with any body at all, signed and sealed by the real owner. */
    const signed = (fields: Record<string, unknown>) => finalizeEvent({
      kind: KINDS.INVITATION_GRANT,
      created_at: NOW,
      tags: [['d', deriveInvitationId(invitation)], ['p', requester]],
      content: nip44.v2.encrypt(JSON.stringify(fields), nip44.v2.utils.getConversationKey(inviterSk, requester)),
    }, inviterSk)
    return { invitation, inviterSk, requesterSk, encode, decode, base, body, signed }
  }

  it('carries the desk and the passed epochs, oldest first, and reads them back', () => {
    const s = setup()
    const grant = encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...current, passed: [...passed].reverse() } })
    expect(s.body(grant)).toEqual({ ...s.base, desk: 'authority', passed: wire(passed) })
    expect(decodeOwnerApprovedRoomAdmissionGrant(grant, s.decode)).toEqual({ secret, epoch: current })
  })

  it('without them, writes and reads the grant exactly as before', () => {
    const s = setup()
    const plain = { epoch: current.epoch, secret: current.secret, rotatedAt }
    for (const approvedEpoch of [plain, { ...plain, passed: [] }]) {
      const grant = encodeInvitationGrant({ ...s.encode, approvedEpoch })
      expect(Object.keys(s.body(grant))).toEqual(['v', 'request', 'secret', 'epoch', 'epochSecret', 'rotatedAt'])
      expect(decodeOwnerApprovedRoomAdmissionGrant(grant, s.decode)).toEqual({ secret, epoch: plain })
    }
    expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, passed: [] }), s.decode)).toEqual({ secret, epoch: plain })
  })

  it('still reads a grant with fields it does not know, and a desk it does not know as none', () => {
    const s = setup()
    const plain = { epoch: current.epoch, secret: current.secret, rotatedAt }
    expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, later: { x: 1 }, note: 'more' }), s.decode)).toEqual({ secret, epoch: plain })
    expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, desk: 'members' }), s.decode)).toEqual({ secret, epoch: plain })
    expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({
      ...s.base, desk: 'authority', passed: wire(passed).map((e) => ({ ...e, later: true })), later: [1, 2],
    }), s.decode)).toEqual({ secret, epoch: current })
    expect(() => encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...current, desk: 'members' as 'authority' } })).toThrow(/desk/)
  })

  it('refuses passed epochs that are not the room\'s earlier ones, when writing and when reading', () => {
    const s = setup()
    const late = { ...current, epoch: 20 }
    const one = (epoch: number, leftAt = NOW - DAY, fill = 30): LeftEpoch => ({ epoch, secret: new Uint8Array(32).fill(fill), leftAt })
    const cases: Array<[string, LeftEpoch[]]> = [
      ['epoch 0', [one(0)]],
      ['more than 16', Array.from({ length: 17 }, (_, i) => one(i + 1, NOW - DAY + i))],
      ['a duplicate epoch', [one(4), one(4, NOW - 2 * DAY, 31)]],
      ['leftAt before rotatedAt', [one(4, rotatedAt - 1)]],
      ['leftAt after the grant', [one(4, NOW + 1)]],
      ['an epoch not before the one granted', [one(20)]],
      ['a secret that is not 32 bytes', [{ ...one(4), secret: new Uint8Array(31) }]],
    ]
    expect(() => encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...late, passed: [one(4), one(5)] } })).not.toThrow()
    for (const [why, list] of cases) {
      expect(() => encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...late, passed: list } }), why).toThrow(/passed epoch/)
      expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, epoch: 20, passed: wire(list) }), s.decode), why).toBeNull()
    }
    for (const bad of [{}, 'none', [null], [{ epoch: 4, secret: 7, leftAt: NOW - DAY }], [{ epoch: 4, secret: b64(new Uint8Array(32)), leftAt: 'yesterday' }]]) {
      expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, epoch: 20, passed: bad }), s.decode), JSON.stringify(bad)).toBeNull()
    }
  })

  it('drops passed epochs the history window no longer covers, and refuses a grant that carries one', () => {
    const s = setup()
    const since = NOW - HISTORY_WINDOW_SECONDS
    const longAgo = { ...current, rotatedAt: since - 10 * DAY }
    const gone: LeftEpoch = { epoch: 1, secret: new Uint8Array(32).fill(41), leftAt: since - 1 }
    const edge: LeftEpoch = { epoch: 2, secret: new Uint8Array(32).fill(42), leftAt: since }
    const kept = encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...longAgo, passed: [gone, edge] } })
    expect(decodeOwnerApprovedRoomAdmissionGrant(kept, s.decode)?.epoch.passed).toEqual([edge])
    const none = encodeInvitationGrant({ ...s.encode, approvedEpoch: { ...longAgo, passed: [gone] } })
    expect(s.body(none).passed).toBeUndefined()
    expect(decodeOwnerApprovedRoomAdmissionGrant(none, s.decode)?.epoch).toEqual({ epoch: 3, secret: current.secret, rotatedAt: longAgo.rotatedAt, desk: 'authority' })
    expect(decodeOwnerApprovedRoomAdmissionGrant(s.signed({ ...s.base, rotatedAt: longAgo.rotatedAt, passed: wire([gone, edge]) }), s.decode)).toBeNull()
  })

  it('reaches the joiner through the exchange, and the host is told when the request was made', async () => {
    const s = setup()
    const relay = new SimRelay()
    const hostTransport = new SimTransport(relay)
    const guestTransport = new SimTransport(relay)
    const madeAt: Array<number | undefined> = []
    const host = hostRoomInvitation({
      transport: hostTransport, invitation: s.invitation, inviterSk: s.inviterSk, roomSecret: secret, now,
      approvedEpoch: () => current,
      admit: (request) => { madeAt.push(request.createdAt); return true },
    })
    try {
      const admission = await requestOwnerApprovedRoomAdmission({ transport: guestTransport, invitation: s.invitation, now, timeoutMs: 800 })
      expect(admission).toEqual({ secret, epoch: current })
      expect(madeAt).toEqual([NOW])
    } finally {
      host.close()
      hostTransport.close()
      guestTransport.close()
    }
  })
})

describe('invitation envelopes', () => {
  it('accepts a fresh request that proves possession of the bearer', () => {
    const host = createRoomInvitation()
    const requesterSk = generateSecretKey()
    const event = encodeInvitationRequest({ invitation: host.invitation, requesterSk, now: NOW })

    expect(decodeInvitationRequest(event, { invitation: host.invitation, now: NOW })).toEqual({
      device: getPublicKey(requesterSk),
      request: event.id,
      createdAt: NOW,
    })
  })

  it('rejects the request with a different bearer, addressee, or stale timestamp', () => {
    const host = createRoomInvitation()
    const event = encodeInvitationRequest({
      invitation: host.invitation,
      requesterSk: generateSecretKey(),
      now: NOW,
    })
    const differentBearer = roomInvitation(new Uint8Array(32).fill(9), host.invitation.inviter)
    const differentInviter = roomInvitation(host.invitation.bearer, getPublicKey(generateSecretKey()))

    expect(decodeInvitationRequest(event, { invitation: differentBearer, now: NOW })).toBeNull()
    expect(decodeInvitationRequest(event, { invitation: differentInviter, now: NOW })).toBeNull()
    expect(decodeInvitationRequest(event, { invitation: host.invitation, now: NOW + 91 })).toBeNull()
  })

  it('accepts only a room secret from the pinned inviter, for this request and requester', () => {
    const host = createRoomInvitation()
    const requesterSk = generateSecretKey()
    const request = encodeInvitationRequest({ invitation: host.invitation, requesterSk, now: NOW })
    const roomSecret = new Uint8Array(32).fill(44)
    const grant = encodeInvitationGrant({
      invitation: host.invitation,
      inviterSk: host.inviterSk,
      requester: getPublicKey(requesterSk),
      request: request.id,
      roomSecret,
      now: NOW,
    })

    expect(
      bytesToHex(
        decodeInvitationGrant(grant, {
          invitation: host.invitation,
          requesterSk,
          request: request.id,
          now: NOW,
        })!,
      ),
    ).toBe(bytesToHex(roomSecret))
    expect(
      decodeInvitationGrant(grant, {
        invitation: host.invitation,
        requesterSk,
        request: 'f'.repeat(64),
        now: NOW,
      }),
    ).toBeNull()
    expect(
      decodeInvitationGrant(grant, {
        invitation: host.invitation,
        requesterSk: generateSecretKey(),
        request: request.id,
        now: NOW,
      }),
    ).toBeNull()
  })

  it('refuses a grant signed by somebody other than the inviter in the link', () => {
    const genuine = createRoomInvitation()
    const impostor = createRoomInvitation()
    const requesterSk = generateSecretKey()
    const request = encodeInvitationRequest({ invitation: genuine.invitation, requesterSk, now: NOW })

    // An impostor can make a perfectly valid room and response under their
    // own key. Pinning `inviter` in the link is what makes that response the
    // wrong one rather than a convincing substitution.
    const impostorGrant = encodeInvitationGrant({
      invitation: impostor.invitation,
      inviterSk: impostor.inviterSk,
      requester: getPublicKey(requesterSk),
      request: request.id,
      roomSecret: new Uint8Array(32).fill(8),
      now: NOW,
    })
    expect(
      decodeInvitationGrant(impostorGrant, {
        invitation: genuine.invitation,
        requesterSk,
        request: request.id,
        now: NOW,
      }),
    ).toBeNull()
  })
})

describe('invitation exchange', () => {
  for (const closed of [false, true]) {
    it(`reports a grant only after publication settles${closed ? ', and suppresses a closed host callback' : ''}`, async () => {
      const relay = new SimRelay()
      const base = new SimTransport(relay)
      let release!: () => void
      const waiting = new Promise<void>(resolve => { release = resolve })
      let publishing = false
      const transport: RelayTransport = {
        publish: event => {
          if (event.kind !== KINDS.INVITATION_GRANT) return base.publish(event)
          publishing = true
          return waiting.then(() => base.publish(event))
        },
        subscribe: (...args) => base.subscribe(...args),
        close: () => base.close(),
      }
      const host = createRoomInvitation()
      const requesterSk = generateSecretKey()
      const request = encodeInvitationRequest({ invitation: host.invitation, requesterSk, now: NOW, name: 'Rowan' })
      const admitted: string[] = []
      const published: string[] = []
      const serving = hostRoomInvitation({
        transport, invitation: host.invitation, inviterSk: host.inviterSk,
        roomSecret: new Uint8Array(32).fill(73), now,
        onAdmitted: device => admitted.push(device),
        onGrantPublished: request => published.push(request.request),
      })
      try {
        await base.publish(request)
        await expect.poll(() => publishing).toBe(true)
        expect(admitted).toEqual([])
        expect(published).toEqual([])
        if (closed) serving.close()
        release()
        await expect.poll(() => relay.published.filter(event => event.kind === KINDS.INVITATION_GRANT).length).toBe(1)
        // Let both the transport acknowledgement and its observer settle.
        await waiting
        await new Promise(resolve => setTimeout(resolve, 0))
        expect(admitted).toEqual(closed ? [] : [getPublicKey(requesterSk)])
        expect(published).toEqual(closed ? [] : [request.id])
      } finally { serving.close(); release() }
    })
  }

  for (const synchronous of [false, true]) {
    it(`reports ${synchronous ? 'a synchronous throw' : 'a rejected publication'} for the exact request without claiming admission`, async () => {
      const relay = new SimRelay()
      const base = new SimTransport(relay)
      const failure = new Error('Synthetic grant publication failure')
      const transport: RelayTransport = {
        publish: event => {
          if (event.kind !== KINDS.INVITATION_GRANT) return base.publish(event)
          if (synchronous) throw failure
          return Promise.reject(failure)
        },
        subscribe: (...args) => base.subscribe(...args),
        close: () => base.close(),
      }
      const host = createRoomInvitation()
      const requesterSk = generateSecretKey()
      const request = encodeInvitationRequest({ invitation: host.invitation, requesterSk, now: NOW, name: 'Rowan' })
      const admitted: string[] = []
      const failures: Array<{ request: string; error: unknown }> = []
      const serving = hostRoomInvitation({
        transport, invitation: host.invitation, inviterSk: host.inviterSk,
        roomSecret: new Uint8Array(32).fill(73), now,
        onAdmitted: device => admitted.push(device),
        onGrantFailed: (request, error) => failures.push({ request: request.request, error }),
      })
      try {
        await base.publish(request)
        await expect.poll(() => failures.length).toBe(1)
        expect(failures).toEqual([{ request: request.id, error: failure }])
        expect(admitted).toEqual([])
        expect(relay.published.filter(event => event.kind === KINDS.INVITATION_GRANT)).toEqual([])
      } finally { serving.close() }
    })
  }

  it('a throwing publication observer does not change the outcome or stop later guests', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const roomSecret = new Uint8Array(32).fill(73)
    const admitted: string[] = []
    const failures: unknown[] = []
    const serving = hostRoomInvitation({
      transport: new SimTransport(relay), invitation: host.invitation,
      inviterSk: host.inviterSk, roomSecret, now,
      onGrantPublished: () => { throw new Error('Synthetic observer failure') },
      onAdmitted: device => admitted.push(device),
      onGrantFailed: (_request, error) => failures.push(error),
    })
    try {
      for (let guest = 0; guest < 2; guest++) {
        const secret = await requestRoomAdmission({ transport: new SimTransport(relay), invitation: host.invitation, now })
        expect(bytesToHex(secret)).toBe(bytesToHex(roomSecret))
      }
      await expect.poll(() => admitted.length).toBe(2)
      expect(new Set(admitted).size).toBe(2)
      expect(failures).toEqual([])
    } finally { serving.close() }
  })

  it('turns a bearer into the room secret without putting that secret in the request', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const roomSecret = new Uint8Array(32).fill(73)
    const serving = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      inviterSk: host.inviterSk,
      roomSecret,
      now,
    })

    const admitted = await requestRoomAdmission({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      now,
    })
    serving.close()

    expect(bytesToHex(admitted)).toBe(bytesToHex(roomSecret))
    const requestWire = JSON.stringify(
      relay.published.filter((event) => event.kind === 20466),
    )
    expect(requestWire).not.toContain(bytesToHex(roomSecret))
  })

  it('lets an admitted member keep the same link alive after the creator leaves', async () => {
    const relay = new SimRelay()
    const root = createRoomInvitation()
    const roomSecret = new Uint8Array(32).fill(74)
    const creator = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: root.inviterSk,
      roomSecret,
      now,
    })

    const first = await requestRoomAdmissionCapability({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      now,
    })
    const firstRequest = relay.published.find((event) => event.kind === 20466)!
    creator.close()

    let memberAdmissions = 0
    const member = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: first.delegate.delegateSk,
      delegation: first.delegate.chain,
      roomSecret: first.secret,
      now,
      onAdmitted: () => { memberAdmissions += 1 },
    })
    // Lenient public relays sometimes replay ephemeral requests to a new
    // subscription. The member must not grant its own original request.
    await new SimTransport(relay).publish(firstRequest)
    expect(memberAdmissions).toBe(0)
    const second = await requestRoomAdmission({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      now,
    })
    // Receiving the grant can precede the publisher's acknowledgement.
    // Wait for that acknowledgement before closing the serving desk.
    await expect.poll(() => memberAdmissions).toBe(1)
    member.close()

    expect(bytesToHex(second)).toBe(bytesToHex(roomSecret))
    expect(memberAdmissions).toBe(1)
    expect(first.delegate.chain).toHaveLength(1)
    expect(
      verifyInvitationDelegation(root.invitation, first.delegate.chain, NOW),
    ).toBe(getPublicKey(first.delegate.delegateSk))
  })

  it('rejects a tampered delegation chain', async () => {
    const relay = new SimRelay()
    const root = createRoomInvitation()
    const creator = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: root.inviterSk,
      roomSecret: new Uint8Array(32).fill(75),
      now,
    })
    const admitted = await requestRoomAdmissionCapability({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      now,
    })
    creator.close()

    const tampered = admitted.delegate.chain.map((cert) => ({ ...cert, delegate: 'a'.repeat(64) }))
    expect(verifyInvitationDelegation(root.invitation, tampered, NOW)).toBeNull()
    expect(() => hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: admitted.delegate.delegateSk,
      delegation: tampered,
      roomSecret: admitted.secret,
      now,
    })).toThrow(/not delegated/)
    expect(() => hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: admitted.delegate.delegateSk,
      delegation: admitted.delegate.chain,
      roomSecret: new Uint8Array(32).fill(99),
      now,
    })).toThrow(/another room/)
  })

  it('stops delegated responders when the creator retires the link', async () => {
    const relay = new SimRelay()
    const root = createRoomInvitation()
    const roomSecret = new Uint8Array(32).fill(76)
    const creator = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: root.inviterSk,
      roomSecret,
      now,
    })
    const admitted = await requestRoomAdmissionCapability({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      now,
    })
    creator.close()

    let retired = false
    hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      inviterSk: admitted.delegate.delegateSk,
      delegation: admitted.delegate.chain,
      roomSecret,
      now,
      onRetired: () => { retired = true },
    })
    await new SimTransport(relay).publish(encodeInvitationRetirement({
      invitation: root.invitation,
      inviterSk: root.inviterSk,
      now: NOW,
    }))

    expect(retired).toBe(true)
    await expect(requestRoomAdmission({
      transport: new SimTransport(relay),
      invitation: root.invitation,
      now,
      timeoutMs: 30,
      retryMs: 10,
    })).rejects.toThrow(/not answering/)
  })

  it('retires a link for future admissions when its host is closed', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const serving = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      inviterSk: host.inviterSk,
      roomSecret: new Uint8Array(32).fill(1),
      now,
    })
    serving.close()

    await expect(
      requestRoomAdmission({
        transport: new SimTransport(relay),
        invitation: host.invitation,
        now,
        timeoutMs: 30,
        retryMs: 10,
      }),
    ).rejects.toThrow(/not answering/)
  })

  it('fails an in-flight admission immediately on the creator tombstone', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const waiting = requestRoomAdmission({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      now,
      timeoutMs: 1_000,
    })
    await new SimTransport(relay).publish(encodeInvitationRetirement({
      invitation: host.invitation,
      inviterSk: host.inviterSk,
      now: NOW,
    }))
    await expect(waiting).rejects.toThrow(/retired/)
  })

  it('says the room was ended when the tombstone carries it, and stays an ordinary retirement to older readers', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const waiting = requestRoomAdmission({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      now,
      timeoutMs: 1_000,
    })
    const ended = encodeInvitationRetirement({ invitation: host.invitation, inviterSk: host.inviterSk, now: NOW, ended: true })
    await new SimTransport(relay).publish(ended)
    await expect(waiting).rejects.toThrow(ROOM_ENDED_MESSAGE)
    expect(JSON.parse(ended.content)).toEqual({ v: 1, ended: true })
    expect(decodeInvitationRetirement(ended, host.invitation)).toBe(true)
    expect(decodeInvitationRetirementNotice(ended, host.invitation)).toEqual({ ended: true })
    const plain = encodeInvitationRetirement({ invitation: host.invitation, inviterSk: host.inviterSk, now: NOW })
    expect(JSON.parse(plain.content)).toEqual({ v: 1 })
    expect(decodeInvitationRetirementNotice(plain, host.invitation)).toEqual({ ended: false })
    expect(decodeInvitationRetirementNotice(ended, createRoomInvitation().invitation)).toBeUndefined()
  })

  it('an ended room\'s tombstone may say it self-destructs; without the flag it is what 0.8.0 wrote', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const waiting = requestRoomAdmission({ transport: new SimTransport(relay), invitation: host.invitation, now, timeoutMs: 1_000 })
    const destructed = encodeInvitationRetirement({ invitation: host.invitation, inviterSk: host.inviterSk, now: NOW, ended: true, destruct: true })
    await new SimTransport(relay).publish(destructed)
    await expect(waiting).rejects.toThrow(ROOM_ENDED_MESSAGE)
    expect(destructed.content).toBe('{"v":1,"ended":true,"destruct":true}')
    expect(JSON.stringify(destructed.tags)).not.toContain('destruct')
    expect(decodeInvitationRetirement(destructed, host.invitation)).toBe(true)
    expect(decodeInvitationRetirementNotice(destructed, host.invitation)).toEqual({ ended: true, destruct: true })
    for (const destruct of [undefined, false]) {
      const ended = encodeInvitationRetirement({ invitation: host.invitation, inviterSk: host.inviterSk, now: NOW, ended: true, destruct })
      expect(ended.content).toBe('{"v":1,"ended":true}')
      expect(decodeInvitationRetirementNotice(ended, host.invitation)).toEqual({ ended: true })
    }
  })

  it('refuses to write self-destruct on a link that is only retired, and does not believe one', () => {
    const host = createRoomInvitation()
    expect(() => encodeInvitationRetirement({ invitation: host.invitation, inviterSk: host.inviterSk, now: NOW, destruct: true }))
      .toThrow(/only an ended room/)
    // A tombstone is never refused for a malformed flag: a retired link must stay retired.
    const sign = (body: unknown) => finalizeEvent({
      kind: KINDS.INVITATION_RETIREMENT, created_at: NOW, tags: [['d', deriveInvitationId(host.invitation)]], content: JSON.stringify(body),
    }, host.inviterSk)
    expect(decodeInvitationRetirementNotice(sign({ v: 1, destruct: true }), host.invitation)).toEqual({ ended: false })
    for (const destruct of ['true', 1, false, null]) {
      expect(decodeInvitationRetirementNotice(sign({ v: 1, ended: true, destruct }), host.invitation)).toEqual({ ended: true })
    }
  })
})

describe('asking before letting people in', () => {
  it('a request carries who is asking, and a host with an admit hook grants only what it says yes to', async () => {
    const relay = new SimRelay()
    const host = createRoomInvitation()
    const roomSecret = new Uint8Array(32).fill(41)
    const asked: Array<{ name?: string; participant?: string }> = []
    const participant = getPublicKey(generateSecretKey())
    const serving = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation: host.invitation,
      inviterSk: host.inviterSk,
      roomSecret,
      now,
      admit: (request) => { asked.push({ name: request.name, participant: request.participant }); return request.name === 'Rowan' },
    })
    const admitted = await requestRoomAdmission({
      transport: new SimTransport(relay), invitation: host.invitation, now, name: '  Rowan  ', participant,
    })
    expect(bytesToHex(admitted)).toBe(bytesToHex(roomSecret))
    expect(asked).toEqual([{ name: 'Rowan', participant }])

    await expect(requestRoomAdmission({
      transport: new SimTransport(relay), invitation: host.invitation, now, name: 'Stranger', timeoutMs: 300, retryMs: 100,
    })).rejects.toThrow()
    expect(asked).toHaveLength(2)
    serving.close()
  })

  it('a request with no name still decodes, and a bad participant is dropped rather than refused', () => {
    const host = createRoomInvitation()
    const sk = generateSecretKey()
    const plain = encodeInvitationRequest({ invitation: host.invitation, requesterSk: sk, now: NOW })
    expect(decodeInvitationRequest(plain, { invitation: host.invitation, now: NOW })).toEqual({ device: getPublicKey(sk), request: plain.id, createdAt: NOW })
    expect(() => encodeInvitationRequest({ invitation: host.invitation, requesterSk: sk, now: NOW, participant: 'nope' })).toThrow()
  })

  it('a request says when it was made: the signed event\'s own time, not the reader\'s', () => {
    const host = createRoomInvitation()
    const earlier = encodeInvitationRequest({ invitation: host.invitation, requesterSk: generateSecretKey(), now: NOW - 30 })
    expect(decodeInvitationRequest(earlier, { invitation: host.invitation, now: NOW })?.createdAt).toBe(earlier.created_at)
    expect(earlier.created_at).toBe(NOW - 30)
  })
})
