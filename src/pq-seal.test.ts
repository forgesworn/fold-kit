import { describe, expect, it } from 'vitest'
import { bytesToHex, randomBytes } from '@noble/hashes/utils'
import { generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import {
  REKEY_SHARD_KIND,
  createDeviceCredential,
  createRoomInvitation,
  decodeEpochGrant,
  decodeLivePersistentAnswer,
  decodeLivePersistentRequest,
  decodeRekeyEvent,
  decodeRekeyShardEvent,
  deriveRoom,
  encodeEpochGrant,
  encodeInvitationRequest,
  encodeLivePersistentAnswer,
  encodeLivePersistentRequest,
  encodePersistentInvitation,
  encodeRekeyEvents,
  generatePqSealKey,
  generateSealKey,
  hostMemberEpochDesk,
  hostRoomEpoch,
  hostRoomInvitation,
  initPqWasm,
  localIdentity,
  memberEpochSource,
  mlKem768CheckEk,
  mlKem768Decaps,
  mlKem768Encaps,
  mlKem768Keygen,
  openHybridSealed,
  openSealed,
  pqBackend,
  pqSealCommitment,
  readRekeyCommit,
  requestRoomAdmissionCapability,
  requestRoomEpoch,
  sealTo,
  verifiedPqSealEk,
} from './index.js'
import type { RelayTransport } from './transport.js'
import { pureDecaps, pureEncapsDeterministic, pureKeygenFromSeed } from './ml-kem-768-pure.js'
import { SimRelay, SimTransport } from '../test/sim-relay.js'

const NOW = 1_800_000_000

describe('Phase 4 PQ ordinary rooms in fold-kit', () => {
  it('activates embedded Rust WASM backend and matches pure TS', async () => {
    const ok = await initPqWasm()
    expect(ok).toBe(true)
    expect(pqBackend()).toBe('wasm')
    const d = randomBytes(32)
    const z = randomBytes(32)
    const m = randomBytes(32)
    const pureKp = pureKeygenFromSeed(d, z)
    const { ek, dk } = mlKem768Keygen()
    expect(mlKem768CheckEk(ek)).toBe(true)
    expect(mlKem768CheckEk(pureKp.ek)).toBe(true)
    const wEnc = mlKem768Encaps(pureKp.ek, m)
    const pEnc = pureEncapsDeterministic(pureKp.ek, m)
    expect(wEnc.ct).toEqual(pEnc.ct)
    expect(wEnc.ss).toEqual(pEnc.ss)
    expect(mlKem768Decaps(pureKp.dk, wEnc.ct)).toEqual(pureDecaps(pureKp.dk, wEnc.ct))
    expect(mlKem768Decaps(dk, mlKem768Encaps(ek).ct).length).toBe(32)
  })

  it('enforces pqseal credential commitment binding and fails closed on pq1. tampering', async () => {
    const id = localIdentity(generateSecretKey())
    const deviceSk = generateSecretKey()
    const device = getPublicKey(deviceSk)
    const senderSk = generateSecretKey()
    const sender = getPublicKey(senderSk)
    const seal = generateSealKey()
    const pq = generatePqSealKey()
    const roguePq = generatePqSealKey()
    const { roomId } = deriveRoom(randomBytes(32))

    const cred = await createDeviceCredential({
      identity: id,
      devicePubkey: device,
      roomId,
      expiresAt: NOW + 3600,
      now: () => NOW,
      seal: seal.pubkey,
      pqSeal: pq.commitment,
    })

    // Committed key passes, mismatched key is refused (falls back to classical seal)
    expect(verifiedPqSealEk(pq.ek, cred)).toEqual(pq.ek)
    expect(verifiedPqSealEk(roguePq.ek, cred)).toBeUndefined()

    const rogueAttempt = sealTo('secret', senderSk, device, cred, { pqSeal: roguePq.ek })
    expect(rogueAttempt.startsWith('pq1.')).toBe(false)

    const pqCipher = sealTo('secret', senderSk, device, cred, { pqSeal: pq.ek })
    expect(pqCipher.startsWith('pq1.')).toBe(true)
    expect(openSealed(pqCipher, sender, deviceSk, [seal.secretKey], [{ pqSeed: pq.seed, sealSk: seal.secretKey }])).toBe('secret')

    // Wrong PQ seed fails closed (even with right classical sealSk)
    expect(() => openSealed(pqCipher, sender, deviceSk, [seal.secretKey], [{ pqSeed: roguePq.seed, sealSk: seal.secretKey }])).toThrow()
    // Wrong classical sealSk fails closed (even with right PQ seed)
    expect(() => openSealed(pqCipher, sender, deviceSk, [seal.secretKey], [{ pqSeed: pq.seed, sealSk: generateSecretKey() }])).toThrow()
    // Mutated KEM ciphertext fails closed
    const parts = pqCipher.split('.')
    const flipped = `pq1.${parts[1]!.slice(0, -1)}${parts[1]!.endsWith('A') ? 'B' : 'A'}.${parts[2]}`
    expect(() => openHybridSealed(flipped, sender, deviceSk, [{ pqSeed: pq.seed, sealSk: seal.secretKey }])).toThrow()
    // Never falls back to classical open
    expect(() => openSealed(pqCipher, sender, deviceSk, [seal.secretKey], [])).toThrow()
  })

  it('splits large PQ rekeys into kind-1462 + kind-1466 shards all <= 64 KiB and handles mixed rooms', async () => {
    const roomSecret = randomBytes(32)
    const { roomId, roomKey } = deriveRoom(roomSecret)
    const authoritySk = generateSecretKey()
    const authority = getPublicKey(authoritySk)
    const participant = localIdentity(generateSecretKey())
    const next = { epoch: 1, secret: randomBytes(32) }

    const recipients: Array<{
      deviceSk: Uint8Array
      device: string
      sealSk?: Uint8Array
      pqSeed?: Uint8Array
      cred?: Awaited<ReturnType<typeof createDeviceCredential>>
      pqEk?: Uint8Array
    }> = []

    // 45 PQ-capable devices + 5 legacy classical devices
    for (let i = 0; i < 45; i++) {
      const deviceSk = generateSecretKey()
      const device = getPublicKey(deviceSk)
      const seal = generateSealKey()
      const pq = generatePqSealKey()
      const cred = await createDeviceCredential({
        identity: participant,
        devicePubkey: device,
        roomId,
        expiresAt: NOW + 3600,
        now: () => NOW,
        seal: seal.pubkey,
        pqSeal: pq.commitment,
      })
      recipients.push({ deviceSk, device, sealSk: seal.secretKey, pqSeed: pq.seed, cred, pqEk: pq.ek })
    }
    for (let i = 0; i < 5; i++) {
      const deviceSk = generateSecretKey()
      recipients.push({ deviceSk, device: getPublicKey(deviceSk) })
    }

    const events = encodeRekeyEvents({
      roomId,
      authoritySk,
      current: { epoch: 0, id: roomId, key: roomKey },
      next,
      recipients: recipients.map((r) => ({
        device: r.device,
        ...(r.cred ? { credential: r.cred } : {}),
        ...(r.pqEk ? { pqSeal: r.pqEk } : {}),
      })),
      removed: [],
      now: NOW + 10,
      oneTimeSender: true,
    })

    expect(events.length).toBeGreaterThan(1)
    expect(events[0]!.kind).toBe(1462)
    for (let i = 1; i < events.length; i++) expect(events[i]!.kind).toBe(REKEY_SHARD_KIND)
    for (const ev of events) {
      expect(new TextEncoder().encode(JSON.stringify(['EVENT', ev])).length).toBeLessThanOrEqual(65_536)
    }

    const primary = events[0]!
    const primaryCommit = readRekeyCommit(primary, {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
    })
    expect(primaryCommit).toBeDefined()
    // Check last PQ device (in a shard) and last legacy device
    const lastPq = recipients[44]!
    let recovered: Uint8Array | undefined
    for (const shard of events.slice(1)) {
      const s = decodeRekeyShardEvent(shard, {
        roomId,
        authority,
        current: { epoch: 0, id: roomId, key: roomKey },
        deviceSk: lastPq.deviceSk,
        sealSks: [lastPq.sealSk!],
        pqSealKeys: [{ pqSeed: lastPq.pqSeed!, sealSk: lastPq.sealSk! }],
        primaryId: primary.id,
        expectedCommit: primaryCommit,
      })
      if (s?.secret) recovered = s.secret
    }
    expect(bytesToHex(recovered!)).toBe(bytesToHex(next.secret))

    // Commitment mismatch on shard is rejected
    const badCommitShard = decodeRekeyShardEvent(events[1]!, {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
      deviceSk: lastPq.deviceSk,
      sealSks: [lastPq.sealSk!],
      pqSealKeys: [{ pqSeed: lastPq.pqSeed!, sealSk: lastPq.sealSk! }],
      primaryId: primary.id,
      expectedCommit: '00'.repeat(32),
    })
    expect(badCommitShard).toBeNull()

    // Legacy device opens its copy classically
    const lastLegacy = recipients[49]!
    let legacySecret: Uint8Array | undefined
    const pNotice = decodeRekeyEvent(primary, {
      roomId,
      authority,
      current: { epoch: 0, id: roomId, key: roomKey },
      deviceSk: lastLegacy.deviceSk,
    })
    if (pNotice?.secret) legacySecret = pNotice.secret
    for (const shard of events.slice(1)) {
      const s = decodeRekeyShardEvent(shard, {
        roomId,
        authority,
        current: { epoch: 0, id: roomId, key: roomKey },
        deviceSk: lastLegacy.deviceSk,
        primaryId: primary.id,
        expectedCommit: primaryCommit,
      })
      if (s?.secret) legacySecret = s.secret
    }
    expect(bytesToHex(legacySecret!)).toBe(bytesToHex(next.secret))
  })

  it('performs 0-RTT PQ link admission and live persistent PQ admission', async () => {
    const relay = new SimRelay()
    const roomSecret = randomBytes(32)
    const { roomId } = deriveRoom(roomSecret)
    const { invitation, inviterSk } = createRoomInvitation(true)

    const host = hostRoomInvitation({
      transport: new SimTransport(relay),
      invitation,
      inviterSk,
      roomSecret,
      now: () => NOW,
    })
    const admission = await requestRoomAdmissionCapability({
      transport: new SimTransport(relay),
      invitation,
      now: () => NOW,
    })
    host.close()
    expect(admission.secret).toEqual(roomSecret)

    // Live persistent PQ exchange
    const requesterSk = generateSecretKey()
    const ephPq = generatePqSealKey()
    const invEvent = encodePersistentInvitation({ invitation, inviterSk, roomSecret, now: NOW })
    const liveReq = encodeLivePersistentRequest({
      invitation,
      roomId,
      requesterSk,
      now: NOW,
      pqEk: ephPq.ek,
    })
    const parsedReq = decodeLivePersistentRequest(liveReq, { invitation, roomId, now: NOW })
    expect(parsedReq?.pqEk).toEqual(ephPq.ek)
    const liveAns = encodeLivePersistentAnswer({
      invitation,
      roomId,
      request: liveReq,
      invitationEvent: invEvent,
      inviterSk,
      epoch: 1,
      now: NOW,
    })
    expect(liveAns.content.startsWith('pq1.')).toBe(true)
    const parsedAns = decodeLivePersistentAnswer(liveAns, {
      invitation,
      roomId,
      request: liveReq,
      requesterSk,
      now: NOW,
      pqSeed: ephPq.seed,
    })
    expect(parsedAns?.admission.secret).toEqual(roomSecret)
    expect(parsedAns?.epochHint).toBe(1)
  })

  it('serves PQ hybrid grants from authority desk and member desk', async () => {
    const relay = new SimRelay()
    const roomSecret = randomBytes(32)
    const { roomId, roomKey } = deriveRoom(roomSecret)
    const authoritySk = generateSecretKey()
    const authority = getPublicKey(authoritySk)
    const participant = localIdentity(generateSecretKey())
    const epoch1 = { epoch: 1, secret: randomBytes(32) }

    const askerSk = generateSecretKey()
    const asker = getPublicKey(askerSk)
    const askerSeal = generateSealKey()
    const askerPq = generatePqSealKey()
    const askerCred = await createDeviceCredential({
      identity: participant,
      devicePubkey: asker,
      roomId,
      expiresAt: NOW + 3600,
      now: () => NOW,
      seal: askerSeal.pubkey,
      pqSeal: askerPq.commitment,
    })

    const desk = hostRoomEpoch({
      transport: new SimTransport(relay),
      roomId,
      authoritySk,
      roomKey,
      current: () => epoch1,
      removed: () => new Set(),
      credentialFor: () => askerCred,
      pqSealFor: () => askerPq.ek,
      now: () => NOW,
      replyDelayMs: [0, 0],
      oneTimeSender: true,
    })

    let sawPqGrant = false
    const clientT = new SimTransport(relay)
    const origSub = clientT.subscribe.bind(clientT)
    clientT.subscribe = ((filters, onEvent, onEose) =>
      origSub(filters, (ev) => {
        if (ev.kind === 20469 && ev.content.startsWith('pq1.')) sawPqGrant = true
        onEvent(ev)
      }, onEose)) as RelayTransport['subscribe']

    const granted = await requestRoomEpoch({
      transport: clientT,
      roomId,
      authority,
      deviceSk: askerSk,
      roomKey,
      credential: askerCred,
      sealSks: () => [askerSeal.secretKey],
      pqSealKeys: () => [{ pqSeed: askerPq.seed, sealSk: askerSeal.secretKey }],
      pqSeal: askerPq.ek,
      now: () => NOW,
      timeoutMs: 2000,
      retryMs: 200,
    })
    desk.close()
    expect(sawPqGrant).toBe(true)
    expect(granted.epoch).toEqual(epoch1)

    // Member desk catch-up with PQ hybrid seal
    const [rekey1] = encodeRekeyEvents({
      roomId,
      authoritySk,
      current: { epoch: 0, id: roomId, key: roomKey },
      next: epoch1,
      recipients: [],
      removed: [],
      commit: true,
      now: NOW,
    })
    const helperSk = generateSecretKey()
    const memberDesk = hostMemberEpochDesk({
      transport: new SimTransport(relay),
      roomId,
      authority,
      deviceSk: helperSk,
      roomKey,
      current: () => epoch1,
      rekeyAt: (n) => (n === 1 ? rekey1 : undefined),
      removed: () => new Set(),
      credentialFor: () => askerCred,
      pqSealFor: () => askerPq.ek,
      now: () => NOW,
      jitterMs: 0,
    })

    let sawMemberPqGrant = false
    const mTransport = new SimTransport(relay)
    const mOrigSub = mTransport.subscribe.bind(mTransport)
    mTransport.subscribe = ((filters, onEvent, onEose) =>
      mOrigSub(filters, (ev) => {
        if (ev.kind === 20472 && ev.content.startsWith('pq1.')) sawMemberPqGrant = true
        onEvent(ev)
      }, onEose)) as RelayTransport['subscribe']

    const memberSource = memberEpochSource({
      transport: mTransport,
      roomId,
      authority,
      deviceSk: askerSk,
      roomKey,
      credential: askerCred,
      current: { epoch: 0, id: roomId, key: roomKey },
      sealSks: () => [askerSeal.secretKey],
      pqSealKeys: () => [{ pqSeed: askerPq.seed, sealSk: askerSeal.secretKey }],
      pqSeal: askerPq.ek,
      now: () => NOW,
      retryMs: 100,
    })
    const memberGranted = await new Promise<Awaited<ReturnType<typeof requestRoomEpoch>>>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('member desk timed out')), 2000)
      let stop: (() => void) | undefined
      stop = memberSource.start((g) => {
        clearTimeout(t)
        stop?.()
        resolve(g)
      })
    })
    memberDesk.close()
    expect(sawMemberPqGrant).toBe(true)
    expect(memberGranted.epoch).toEqual(epoch1)
  })
})
