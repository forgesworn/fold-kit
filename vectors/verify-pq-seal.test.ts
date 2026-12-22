import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { sha256 } from '@noble/hashes/sha2'
import { base64urlnopad } from '@scure/base'
import { getPublicKey } from 'nostr-tools/pure'
import { withStubbedRandomness } from './lib/determinism.mjs'
import { verifyDeviceCredential } from '../src/credential.js'
import { deriveRoom } from '../src/room.js'
import {
  mlKem768KeygenFromSeed,
  mlKem768Encaps,
  mlKem768Decaps,
  mlKem768DecapsFromSeed,
} from '../src/ml-kem-768.js'
import {
  credentialPqSeal,
  pqSealCommitment,
  pqSealFromSeed,
  sealTo,
  openSealed,
} from '../src/seal.js'
import {
  encodeRekeyEvents,
  decodeRekeyEvent,
  decodeRekeyShardEvent,
  readRekeyCommit,
  encodeEpochRequest,
  decodeEpochRequest,
  encodeEpochGrant,
  decodeEpochGrant,
} from '../src/epoch.js'
import {
  encodeMemberEpochRequest,
  decodeMemberEpochRequest,
  encodeMemberEpochGrant,
  decodeMemberEpochGrant,
} from '../src/member-epoch.js'
import {
  encodeInvitationRequest,
  decodeInvitationRequest,
  encodeInvitationGrant,
  decodeRoomAdmissionGrant,
} from '../src/invitation.js'

const here = dirname(fileURLToPath(import.meta.url))
const doc = JSON.parse(readFileSync(join(here, 'pq-seal-vectors.json'), 'utf8'))
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const vectors = doc.groups.pqSeal as any[]
const vec = (name: string) => vectors.find((v) => v.name === name)!
const draws = (arr: string[]) => arr.map(hexToBytes)
const plain = (e: Record<string, unknown>) => ({
  id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig,
})

describe('pq-seal-vectors', () => {
  it('mlkem768-kat matches FIPS 203 keygen, encaps, decaps, and implicit rejection', () => {
    const v = vec('mlkem768-kat')
    const d = hexToBytes(v.input.dHex)
    const z = hexToBytes(v.input.zHex)
    const m = hexToBytes(v.input.mHex)
    const { ek, dk } = mlKem768KeygenFromSeed(d, z)
    expect(base64urlnopad.encode(ek)).toBe(v.output.ekBase64)
    expect(pqSealCommitment(ek)).toBe(v.output.ekSha256)
    expect(bytesToHex(sha256(dk))).toBe(v.output.dkSha256)
    const { ct, ss } = mlKem768Encaps(ek, m)
    expect(base64urlnopad.encode(ct)).toBe(v.output.ctBase64)
    expect(bytesToHex(ss)).toBe(v.output.ssHex)
    expect(bytesToHex(mlKem768Decaps(dk, ct))).toBe(v.output.ssHex)
    const seed64 = new Uint8Array(64)
    seed64.set(d, 0)
    seed64.set(z, 32)
    expect(bytesToHex(mlKem768DecapsFromSeed(seed64, ct))).toBe(v.output.ssHex)
    const bad = ct.slice()
    bad[v.input.mutatedCtByteIndex] ^= v.input.mutatedCtXorMask
    expect(bytesToHex(mlKem768Decaps(dk, bad))).toBe(v.output.rejectedSsHex)
    expect(bytesToHex(mlKem768DecapsFromSeed(seed64, bad))).toBe(v.output.rejectedSsHex)
  })

  it('hybrid-seal-and-credential-pqseal reproduces credential tag and pq1. ciphertext byte-for-byte', () => {
    const v = vec('hybrid-seal-and-credential-pqseal')
    expect(verifyDeviceCredential(v.input.credential, { roomId: v.input.roomId, now: v.input.createdAt }).ok).toBe(true)
    expect(credentialPqSeal(v.input.credential)).toBe(v.output.pqSealCommitment)
    const pqKey = pqSealFromSeed(hexToBytes(v.input.pqSeedHex))
    const sealed = withStubbedRandomness(draws(v.input.randomHex), () =>
      sealTo(
        v.input.plaintext,
        hexToBytes(v.input.senderSkHex),
        v.input.credential.tags.find((t: string[]) => t[0] === 'device')[1],
        v.input.credential,
        { pqSeal: pqKey.ek },
      ),
    )
    expect(sealed).toBe(v.output.sealed)
  })

  it('opens hybrid-seal-and-credential-pqseal with paired pqSeed + sealSk', () => {
    const v = vec('hybrid-seal-and-credential-pqseal')
    const opened = openSealed(
      v.output.sealed,
      getPublicKey(hexToBytes(v.input.senderSkHex)),
      hexToBytes(v.input.deviceSkHex),
      [hexToBytes(v.input.sealSkHex)],
      [{ pqSeed: hexToBytes(v.input.pqSeedHex), sealSk: hexToBytes(v.input.sealSkHex) }],
    )
    expect(opened).toBe(v.input.plaintext)
  })

  it('pq-rekey-1462 reproduces kind-1462 PQ rekey byte-for-byte', () => {
    const v = vec('pq-rekey-1462')
    const { roomId, roomKey } = deriveRoom(hexToBytes(v.input.roomSecretHex))
    const authoritySk = hexToBytes(v.input.authoritySkHex)
    const deviceSk = hexToBytes(v.input.deviceSkHex)
    const sealSk = hexToBytes(v.input.sealSkHex)
    const pqSeed = hexToBytes(v.input.pqSeedHex)
    const pqKey = pqSealFromSeed(pqSeed)
    const device = getPublicKey(deviceSk)
    const authority = getPublicKey(authoritySk)

    const [event] = withStubbedRandomness(draws(v.input.randomHex), () =>
      encodeRekeyEvents({
        roomId,
        authoritySk,
        current: { epoch: 0, id: roomId, key: roomKey },
        next: { epoch: v.input.nextEpoch, secret: hexToBytes(v.input.nextSecretHex) },
        recipients: [{ device, credential: v.input.credential, pqSeal: pqKey.ek }],
        removed: [],
        commit: true,
        now: v.input.now,
      }),
    )
    expect(plain(event)).toEqual(v.output.event)
    const notice = decodeRekeyEvent(event, {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
      deviceSk,
      sealSks: [sealSk],
      pqSealKeys: [{ pqSeed, sealSk }],
    })
    expect(notice?.sealedMode).toBe('pq-hybrid')
    expect(bytesToHex(notice!.secret!)).toBe(v.input.nextSecretHex)
    expect(readRekeyCommit(event, { roomId, authority, current: { epoch: 0, id: roomId, key: roomKey } })).toBe(v.output.commit)
  })

  it('pq-split-rekey-1466 reproduces split 1462 + 1466 shard events and verifies commit', () => {
    const v = vec('pq-split-rekey-1466')
    const { roomId, roomKey } = deriveRoom(hexToBytes(v.input.roomSecretHex))
    const authoritySk = hexToBytes(v.input.authoritySkHex)
    const authority = getPublicKey(authoritySk)
    const d1Sk = hexToBytes(v.input.device1SkHex)
    const d2Sk = hexToBytes(v.input.device2SkHex)
    const s1Sk = hexToBytes(v.input.seal1SkHex)
    const s2Sk = hexToBytes(v.input.seal2SkHex)
    const p1Seed = hexToBytes(v.input.pq1SeedHex)
    const p2Seed = hexToBytes(v.input.pq2SeedHex)
    const events = withStubbedRandomness(draws(v.input.randomHex), () =>
      encodeRekeyEvents({
        roomId,
        authoritySk,
        current: { epoch: 0, id: roomId, key: roomKey },
        next: { epoch: v.input.nextEpoch, secret: hexToBytes(v.input.nextSecretHex) },
        recipients: [
          { device: getPublicKey(d1Sk), credential: v.input.credential1, pqSeal: pqSealFromSeed(p1Seed).ek },
          { device: getPublicKey(d2Sk), credential: v.input.credential2, pqSeal: pqSealFromSeed(p2Seed).ek },
        ],
        removed: [],
        commit: true,
        now: v.input.now,
        maxBytes: v.input.maxBytes,
      }),
    )
    expect(events).toHaveLength(2)
    expect(plain(events[0])).toEqual(v.output.primaryEvent)
    expect(plain(events[1])).toEqual(v.output.shardEvent)
    const d2Notice = decodeRekeyEvent(events[0], {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
      deviceSk: d2Sk,
      sealSks: [s2Sk],
      pqSealKeys: [{ pqSeed: p2Seed, sealSk: s2Sk }],
    })
    expect(d2Notice?.secret).toBeUndefined()
    const primaryCommit = readRekeyCommit(events[0], { roomId, authority, current: { epoch: 0, id: roomId, key: roomKey } })
    expect(primaryCommit).toBe(v.output.commit)
    const shard = decodeRekeyShardEvent(events[1], {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
      deviceSk: d2Sk,
      sealSks: [s2Sk],
      pqSealKeys: [{ pqSeed: p2Seed, sealSk: s2Sk }],
      primaryId: events[0].id,
      expectedCommit: primaryCommit,
    })
    expect(shard?.sealedMode).toBe('pq-hybrid')
    expect(bytesToHex(shard!.secret!)).toBe(v.input.nextSecretHex)
  })

  it('pq-epoch-request-grant reproduces 20468/20469 PQ epoch grant', () => {
    const v = vec('pq-epoch-request-grant')
    const { roomId, roomKey } = deriveRoom(hexToBytes(v.input.roomSecretHex))
    const authoritySk = hexToBytes(v.input.authoritySkHex)
    const deviceSk = hexToBytes(v.input.deviceSkHex)
    const sealSk = hexToBytes(v.input.sealSkHex)
    const pqSeed = hexToBytes(v.input.pqSeedHex)
    const req = withStubbedRandomness(draws(v.input.requestRandomHex), () =>
      encodeEpochRequest({
        roomId,
        authority: getPublicKey(authoritySk),
        deviceSk,
        roomKey,
        credential: v.input.credential,
        pqSeal: pqSealFromSeed(pqSeed).ek,
        now: v.input.requestNow,
      }),
    )
    expect(plain(req)).toEqual(v.output.requestEvent)
    const decodedReq = decodeEpochRequest(req, { roomId, authoritySk, roomKey, now: v.input.requestNow })
    const grant = withStubbedRandomness(draws(v.input.grantRandomHex), () =>
      encodeEpochGrant({
        roomId,
        authoritySk,
        device: getPublicKey(deviceSk),
        request: req.id,
        now: v.input.grantNow,
        epoch: { epoch: v.input.epoch, secret: hexToBytes(v.input.epochSecretHex) },
        removed: [],
        credential: v.input.credential,
        pqSeal: decodedReq!.pqSeal,
      }),
    )
    expect(plain(grant)).toEqual(v.output.grantEvent)
    const decodedGrant = decodeEpochGrant(grant, {
      roomId,
      authority: getPublicKey(authoritySk),
      deviceSk,
      sealSks: [sealSk],
      pqSealKeys: [{ pqSeed, sealSk }],
      request: req.id,
      now: v.input.grantNow,
    })
    expect(decodedGrant && !decodedGrant.refused && bytesToHex(decodedGrant.epoch.secret)).toBe(v.input.epochSecretHex)
  })

  it('pq-member-epoch-request-grant reproduces 20471/20472 PQ member grant', () => {
    const v = vec('pq-member-epoch-request-grant')
    const { roomId, roomKey } = deriveRoom(hexToBytes(v.input.roomSecretHex))
    const authoritySk = hexToBytes(v.input.authoritySkHex)
    const deviceSk = hexToBytes(v.input.deviceSkHex)
    const sealSk = hexToBytes(v.input.sealSkHex)
    const pqSeed = hexToBytes(v.input.pqSeedHex)
    const authority = getPublicKey(authoritySk)
    const req = withStubbedRandomness(draws(v.input.requestRandomHex), () =>
      encodeMemberEpochRequest({
        roomId,
        authority,
        deviceSk,
        roomKey,
        credential: v.input.credential,
        pqSeal: pqSealFromSeed(pqSeed).ek,
        have: 0,
        now: v.input.requestNow,
      }),
    )
    expect(plain(req)).toEqual(v.output.requestEvent)
    const decodedReq = decodeMemberEpochRequest(req, { roomId, authority, roomKey, now: v.input.requestNow })
    const grant = withStubbedRandomness(draws(v.input.grantRandomHex), () =>
      encodeMemberEpochGrant({
        roomId,
        device: getPublicKey(deviceSk),
        request: req.id,
        epochs: [{ epoch: v.input.epoch, secret: hexToBytes(v.input.epochSecretHex) }],
        rekeys: [v.input.rekeyEvent],
        credential: v.input.credential,
        pqSeal: decodedReq!.pqSeal,
        now: v.input.grantNow,
      }),
    )
    expect(plain(grant)).toEqual(v.output.grantEvent)
    const decodedGrant = decodeMemberEpochGrant(grant, {
      roomId,
      authority,
      deviceSk,
      sealSks: [sealSk],
      pqSealKeys: [{ pqSeed, sealSk }],
      requests: new Set([req.id]),
      current: { epoch: 0, id: roomId, key: roomKey },
      participant: v.input.credential.pubkey,
      now: v.input.grantNow,
    })
    expect(bytesToHex(decodedGrant!.epoch.secret)).toBe(v.input.epochSecretHex)
  })

  it('pq-invitation-0rtt reproduces 0-RTT ephemeral PQ link admission', () => {
    const v = vec('pq-invitation-0rtt')
    const inviterSk = hexToBytes(v.input.inviterSkHex)
    const requesterSk = hexToBytes(v.input.requesterSkHex)
    const ephPqSeed = hexToBytes(v.input.ephPqSeedHex)
    const invitation = { bearer: hexToBytes(v.input.bearerHex), inviter: getPublicKey(inviterSk) }
    const req = withStubbedRandomness(draws(v.input.requestRandomHex), () =>
      encodeInvitationRequest({
        invitation,
        requesterSk,
        now: v.input.requestNow,
        name: 'Rowan',
        pqEk: pqSealFromSeed(ephPqSeed).ek,
      }),
    )
    expect(plain(req)).toEqual(v.output.requestEvent)
    const decodedReq = decodeInvitationRequest(req, { invitation, now: v.input.requestNow })
    const grant = withStubbedRandomness(draws(v.input.grantRandomHex), () =>
      encodeInvitationGrant({
        invitation,
        inviterSk,
        requester: decodedReq!.device,
        request: decodedReq!.request,
        roomSecret: hexToBytes(v.input.roomSecretHex),
        now: v.input.grantNow,
        pqEk: decodedReq!.pqEk,
      }),
    )
    expect(plain(grant)).toEqual(v.output.grantEvent)
    const admission = decodeRoomAdmissionGrant(grant, {
      invitation,
      requesterSk,
      request: decodedReq!.request,
      now: v.input.grantNow,
      pqSeed: ephPqSeed,
    })
    expect(bytesToHex(admission!.secret)).toBe(v.input.roomSecretHex)
  })
})
