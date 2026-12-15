import { readFileSync } from 'node:fs'
import { hexToBytes } from '@noble/hashes/utils'
import { nip44 } from 'nostr-tools'
import { getPublicKey } from 'nostr-tools/pure'
import { expect, it } from 'vitest'
import { withStubbedRandomness } from './lib/determinism.mjs'
import {
  decodeInvitationRequest, decodeOwnerApprovedRoomAdmissionGrant, deriveInvitationId,
  encodeInvitationGrant, encodeInvitationRequest,
} from '../src/invitation.js'
import { encodeRoomLink, parseRoomLink } from '../src/link.js'

const vector = JSON.parse(readFileSync(new URL('./owner-approved-invitation-vectors.json', import.meta.url), 'utf8'))

it('reproduces the owner-approved link, signed request and encrypted grant byte for byte', () => {
  const link = parseRoomLink(vector.link)
  const invitation = link.invitation!
  const inviterSk = hexToBytes(vector.ownerKeyHex)
  const requesterSk = hexToBytes(vector.requesterKeyHex)
  const roomSecret = hexToBytes(vector.roomSecretHex)
  const approvedEpoch = {
    epoch: vector.epoch.epoch, secret: hexToBytes(vector.epoch.secretHex), rotatedAt: vector.epoch.rotatedAt,
  }
  const now = vector.now
  expect(encodeRoomLink(vector.base, link)).toBe(vector.link)
  expect(invitation.inviter).toBe(getPublicKey(inviterSk))
  expect(invitation.ownerApprovedRoom).toBe(vector.roomId)
  expect(deriveInvitationId(invitation)).toBe(vector.invitationId)
  const request = withStubbedRandomness(vector.requestRandom.map(hexToBytes), () =>
    encodeInvitationRequest({ invitation, requesterSk, now }))
  expect(JSON.parse(JSON.stringify(request))).toEqual(vector.request)
  expect(decodeInvitationRequest(request, { invitation, now })).toEqual({ device: request.pubkey, request: request.id, createdAt: now })
  const grant = withStubbedRandomness(vector.grantRandom.map(hexToBytes), () =>
    encodeInvitationGrant({ invitation, inviterSk, requester: request.pubkey, request: request.id, roomSecret, now, approvedEpoch }))
  expect(JSON.parse(JSON.stringify(grant))).toEqual(vector.grant)
  expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { invitation, requesterSk, request: request.id, now })).toEqual({
    secret: roomSecret, epoch: approvedEpoch,
  })
})

it('reproduces a keeper desk grant carrying the desk and passed epochs byte for byte', () => {
  const desk = vector.keeperDesk
  const invitation = parseRoomLink(vector.link).invitation!
  const inviterSk = hexToBytes(vector.ownerKeyHex)
  const requesterSk = hexToBytes(vector.requesterKeyHex)
  const roomSecret = hexToBytes(vector.roomSecretHex)
  const request = vector.request
  const now = vector.now
  const approvedEpoch = {
    epoch: desk.epoch.epoch, secret: hexToBytes(desk.epoch.secretHex), rotatedAt: desk.epoch.rotatedAt, desk: desk.epoch.desk,
    passed: desk.epoch.passed.map((e: { epoch: number; secretHex: string; leftAt: number }) => ({ epoch: e.epoch, secret: hexToBytes(e.secretHex), leftAt: e.leftAt })),
  }
  expect(approvedEpoch.desk).toBe('authority')
  expect(approvedEpoch.passed.length).toBeGreaterThan(0)
  const grant = withStubbedRandomness(desk.grantRandom.map(hexToBytes), () =>
    encodeInvitationGrant({ invitation, inviterSk, requester: request.pubkey, request: request.id, roomSecret, now, approvedEpoch }))
  expect(JSON.parse(JSON.stringify(grant))).toEqual(desk.grant)
  // The plaintext the requester reads, so another client can check its own parser.
  const body = JSON.parse(nip44.v2.decrypt(grant.content, nip44.v2.utils.getConversationKey(requesterSk, grant.pubkey)))
  expect(body).toEqual(desk.body)
  expect(Object.keys(body)).toEqual(['v', 'request', 'secret', 'epoch', 'epochSecret', 'rotatedAt', 'desk', 'passed'])
  expect(decodeOwnerApprovedRoomAdmissionGrant(grant, { invitation, requesterSk, request: request.id, now })).toEqual({
    secret: roomSecret, epoch: approvedEpoch,
  })
})
