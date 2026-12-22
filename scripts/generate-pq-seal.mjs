#!/usr/bin/env node
// Known-answer vectors for Phase 4 hybrid ML-KEM-768 + secp256k1 sealing,
// split rekeys (kind 1462 + 1466), PQ epoch grants, and 0-RTT PQ link admissions.
import { writeFileSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { bytesToHex, concatBytes } from '@noble/hashes/utils'
import { base64urlnopad } from '@scure/base'
import { getPublicKey } from 'nostr-tools/pure'
import { seed32, deriveSecretKey, finalizeDeterministic, withStubbedRandomness } from '../vectors/lib/determinism.mjs'
import {
  KINDS,
  REKEY_SHARD_KIND,
  deriveRoom,
  deriveEpoch,
  createDeviceCredential,
  credentialPqSeal,
  pqSealFromSeed,
  pqSealCommitment,
  mlKem768KeygenFromSeed,
  mlKem768Encaps,
  mlKem768Decaps,
  sealTo,
  openSealed,
  encodeRekeyEvents,
  decodeRekeyEvent,
  decodeRekeyShardEvent,
  readRekeyCommit,
  encodeEpochRequest,
  decodeEpochRequest,
  encodeEpochGrant,
  decodeEpochGrant,
  encodeMemberEpochRequest,
  decodeMemberEpochRequest,
  encodeMemberEpochGrant,
  decodeMemberEpochGrant,
  encodeInvitationRequest,
  decodeInvitationRequest,
  encodeInvitationGrant,
  decodeRoomAdmissionGrant,
} from '../dist/index.js'

const here = dirname(fileURLToPath(import.meta.url))
const outPath = join(here, '..', 'vectors', 'pq-seal-vectors.json')
const nostrToolsVersion = JSON.parse(readFileSync(join(here, '..', 'node_modules', 'nostr-tools', 'package.json'), 'utf8')).version

const NOW = 1_800_000_000
const ROOM_SECRET = seed32('pq-seal/room-secret')
const { roomId, roomKey } = deriveRoom(ROOM_SECRET)
const AUTHORITY_SK = deriveSecretKey('pq-seal/authority')
const AUTHORITY = getPublicKey(AUTHORITY_SK)
const PARTICIPANT_SK = deriveSecretKey('pq-seal/participant')
const PARTICIPANT = getPublicKey(PARTICIPANT_SK)
const DEVICE_SK = deriveSecretKey('pq-seal/device')
const DEVICE = getPublicKey(DEVICE_SK)
const SEAL_SK = deriveSecretKey('pq-seal/classical-seal')
const SEAL_PK = getPublicKey(SEAL_SK)
const PQ_D = seed32('pq-seal/mlkem-d')
const PQ_Z = seed32('pq-seal/mlkem-z')
const PQ_SEED = concatBytes(PQ_D, PQ_Z)
const PQ_KEY = pqSealFromSeed(PQ_SEED)
const PQ_M = seed32('pq-seal/mlkem-m')
const EPOCH_1 = { epoch: 1, secret: seed32('pq-seal/epoch-1') }

const hex = bytesToHex
const r = (label) => seed32(`pq-seal/random/${label}`)
const r48 = (label) => concatBytes(r(`${label}/a`), r(`${label}/b`).subarray(0, 16))
const plain = (e) => ({ id: e.id, pubkey: e.pubkey, created_at: e.created_at, kind: e.kind, tags: e.tags, content: e.content, sig: e.sig })

function recorded(labels, fn) {
  const draws = labels.map((label) => (label.startsWith('48:') ? r48(label.slice(3)) : r(label)))
  const out = withStubbedRandomness(draws, fn)
  return { out, randomHex: draws.map(hex) }
}

const deterministicParticipant = (label) => ({
  pubkey: PARTICIPANT,
  async signEvent(unsigned) {
    return finalizeDeterministic(unsigned, PARTICIPANT_SK, r(`${label}/aux`))
  },
})

const pqCredential = await createDeviceCredential({
  identity: deterministicParticipant('cred'),
  devicePubkey: DEVICE,
  roomId,
  expiresAt: NOW + 43_200,
  now: () => NOW,
  seal: SEAL_PK,
  pqSeal: PQ_KEY.commitment,
})

// 1. Raw ML-KEM-768 KAT
const kemPair = mlKem768KeygenFromSeed(PQ_D, PQ_Z)
const kemEnc = mlKem768Encaps(kemPair.ek, PQ_M)
const kemDecSs = mlKem768Decaps(kemPair.dk, kemEnc.ct)
const mutatedCt = kemEnc.ct.slice()
mutatedCt[17] ^= 0x80
const kemRejSs = mlKem768Decaps(kemPair.dk, mutatedCt)
if (hex(kemDecSs) !== hex(kemEnc.ss) || hex(kemRejSs) === hex(kemEnc.ss)) {
  throw new Error('ML-KEM-768 sanity check failed')
}

// 2. Hybrid sealTo & openSealed
const sealDraw = recorded(['seal/m', 'seal/nonce'], () =>
  sealTo('{"v":1,"secret":"test"}', AUTHORITY_SK, DEVICE, pqCredential, { pqSeal: PQ_KEY.ek }),
)
const openedSeal = openSealed(sealDraw.out, AUTHORITY, DEVICE_SK, [SEAL_SK], [{ pqSeed: PQ_SEED, sealSk: SEAL_SK }])
if (openedSeal !== '{"v":1,"secret":"test"}') throw new Error('hybrid seal roundtrip mismatch')

// 3. Single PQ rekey (kind 1462)
const rekeyRec = recorded(['rekey/m', 'rekey/nonce', 'rekey/body-nonce', 'rekey/sig-aux'], () =>
  encodeRekeyEvents({
    roomId,
    authoritySk: AUTHORITY_SK,
    current: { epoch: 0, id: roomId, key: roomKey },
    next: EPOCH_1,
    recipients: [{ device: DEVICE, credential: pqCredential, pqSeal: PQ_KEY.ek }],
    removed: [],
    commit: true,
    now: NOW + 10,
  }),
)
const rekeyEvent = plain(rekeyRec.out[0])
const decodedRekey = decodeRekeyEvent(rekeyEvent, {
  roomId,
  authority: AUTHORITY,
  current: { epoch: 0, id: roomId, key: roomKey },
  deviceSk: DEVICE_SK,
  sealSks: [SEAL_SK],
  pqSealKeys: [{ pqSeed: PQ_SEED, sealSk: SEAL_SK }],
})
const rekeyCommit = readRekeyCommit(rekeyEvent, {
  roomId,
  authority: AUTHORITY,
  current: { epoch: 0, id: roomId, key: roomKey },
})
if (!decodedRekey?.secret || hex(decodedRekey.secret) !== hex(EPOCH_1.secret) || decodedRekey.sealedMode !== 'pq-hybrid' || !rekeyCommit) {
  throw new Error('PQ rekey decode mismatch')
}

// 4. Split PQ rekey (kind 1462 + kind 1466 shard) using a small maxBytes threshold
const DEV2_SK = deriveSecretKey('pq-seal/device-2')
const DEV2 = getPublicKey(DEV2_SK)
const SEAL2_SK = deriveSecretKey('pq-seal/classical-seal-2')
const SEAL2_PK = getPublicKey(SEAL2_SK)
const PQ2_SEED = concatBytes(seed32('pq-seal/mlkem-d2'), seed32('pq-seal/mlkem-z2'))
const PQ2_KEY = pqSealFromSeed(PQ2_SEED)
const pqCredential2 = await createDeviceCredential({
  identity: deterministicParticipant('cred2'),
  devicePubkey: DEV2,
  roomId,
  expiresAt: NOW + 43_200,
  now: () => NOW,
  seal: SEAL2_PK,
  pqSeal: PQ2_KEY.commitment,
})
const splitRec = recorded(
  [
    'split/m1', 'split/n1', 'split/m2', 'split/n2',
    'split/p-n', 'split/p-aux', 'split/s1-n', 'split/s1-aux',
  ],
  () =>
    encodeRekeyEvents({
      roomId,
      authoritySk: AUTHORITY_SK,
      current: { epoch: 0, id: roomId, key: roomKey },
      next: EPOCH_1,
      recipients: [
        { device: DEVICE, credential: pqCredential, pqSeal: PQ_KEY.ek },
        { device: DEV2, credential: pqCredential2, pqSeal: PQ2_KEY.ek },
      ],
      removed: [],
      commit: true,
      now: NOW + 15,
      maxBytes: 4200,
    }),
)
if (splitRec.out.length !== 2 || splitRec.out[0].kind !== KINDS.ROOM_REKEY || splitRec.out[1].kind !== REKEY_SHARD_KIND) {
  throw new Error(`expected 1 primary + 1 shard, got ${splitRec.out.map((e) => e.kind)}`)
}
const splitPrimary = plain(splitRec.out[0])
const splitShard = plain(splitRec.out[1])
const dev2Commit = readRekeyCommit(splitPrimary, {
  roomId,
  authority: AUTHORITY,
  current: { epoch: 0, id: roomId, key: roomKey },
})
const dev2Shard = decodeRekeyShardEvent(splitShard, {
  roomId,
  authority: AUTHORITY,
  current: { epoch: 0, id: roomId, key: roomKey },
  deviceSk: DEV2_SK,
  sealSks: [SEAL2_SK],
  pqSealKeys: [{ pqSeed: PQ2_SEED, sealSk: SEAL2_SK }],
  primaryId: splitPrimary.id,
  expectedCommit: dev2Commit,
})
if (!dev2Shard?.secret || hex(dev2Shard.secret) !== hex(EPOCH_1.secret) || dev2Shard.sealedMode !== 'pq-hybrid') {
  throw new Error('split shard decode mismatch')
}

// 5. Authority PQ epoch request (20468) + grant (20469)
const epochReqRec = recorded(['epreq/n', 'epreq/aux'], () =>
  encodeEpochRequest({
    roomId,
    authority: AUTHORITY,
    deviceSk: DEVICE_SK,
    roomKey,
    credential: pqCredential,
    pqSeal: PQ_KEY.ek,
    now: NOW + 20,
  }),
)
const epochReq = plain(epochReqRec.out)
const decodedEpochReq = decodeEpochRequest(epochReq, {
  roomId,
  authoritySk: AUTHORITY_SK,
  roomKey,
  now: NOW + 20,
})
const epochGrantRec = recorded(['epgrant/m', 'epgrant/n', 'epgrant/aux'], () =>
  encodeEpochGrant({
    roomId,
    authoritySk: AUTHORITY_SK,
    device: DEVICE,
    request: epochReq.id,
    now: NOW + 21,
    epoch: EPOCH_1,
    removed: [],
    credential: pqCredential,
    pqSeal: decodedEpochReq.pqSeal,
  }),
)
const epochGrantEvent = plain(epochGrantRec.out)
const decodedEpochGrant = decodeEpochGrant(epochGrantEvent, {
  roomId,
  authority: AUTHORITY,
  deviceSk: DEVICE_SK,
  sealSks: [SEAL_SK],
  pqSealKeys: [{ pqSeed: PQ_SEED, sealSk: SEAL_SK }],
  request: epochReq.id,
  now: NOW + 21,
})
if (!decodedEpochGrant || decodedEpochGrant.refused || hex(decodedEpochGrant.epoch.secret) !== hex(EPOCH_1.secret)) {
  throw new Error('PQ epoch grant decode mismatch')
}

// 6. Member PQ epoch request (20471) + grant (20472)
const mReqRec = recorded(['mreq/n', 'mreq/aux'], () =>
  encodeMemberEpochRequest({
    roomId,
    authority: AUTHORITY,
    deviceSk: DEVICE_SK,
    roomKey,
    credential: pqCredential,
    pqSeal: PQ_KEY.ek,
    have: 0,
    now: NOW + 25,
  }),
)
const mReqEvent = plain(mReqRec.out)
const decodedMReq = decodeMemberEpochRequest(mReqEvent, {
  roomId,
  authority: AUTHORITY,
  roomKey,
  now: NOW + 25,
})
const mGrantRec = recorded(['48:mgrant/signer', 'mgrant/m', 'mgrant/n', 'mgrant/aux'], () =>
  encodeMemberEpochGrant({
    roomId,
    device: DEVICE,
    request: mReqEvent.id,
    epochs: [EPOCH_1],
    rekeys: [rekeyEvent],
    credential: pqCredential,
    pqSeal: decodedMReq.pqSeal,
    now: NOW + 26,
  }),
)
const mGrantEvent = plain(mGrantRec.out)
const decodedMGrant = decodeMemberEpochGrant(mGrantEvent, {
  roomId,
  authority: AUTHORITY,
  deviceSk: DEVICE_SK,
  sealSks: [SEAL_SK],
  pqSealKeys: [{ pqSeed: PQ_SEED, sealSk: SEAL_SK }],
  requests: new Set([mReqEvent.id]),
  current: { epoch: 0, id: roomId, key: roomKey },
  participant: PARTICIPANT,
  now: NOW + 26,
})
if (!decodedMGrant || hex(decodedMGrant.epoch.secret) !== hex(EPOCH_1.secret)) {
  throw new Error('PQ member epoch grant decode mismatch')
}

// 7. 0-RTT Ephemeral PQ Link Admission (20466 / 20467)
const INV_BEARER = seed32('pq-seal/inv-bearer')
const INVITATION = { bearer: INV_BEARER, inviter: AUTHORITY }
const REQ_SK = deriveSecretKey('pq-seal/inv-req-sk')
const EPH_PQ_SEED = concatBytes(seed32('pq-seal/eph-d'), seed32('pq-seal/eph-z'))
const EPH_PQ = pqSealFromSeed(EPH_PQ_SEED)
const invReqRec = recorded(['invreq/n', 'invreq/aux'], () =>
  encodeInvitationRequest({
    invitation: INVITATION,
    requesterSk: REQ_SK,
    now: NOW + 30,
    name: 'Rowan',
    pqEk: EPH_PQ.ek,
  }),
)
const invReqEvent = plain(invReqRec.out)
const decodedInvReq = decodeInvitationRequest(invReqEvent, { invitation: INVITATION, now: NOW + 30 })
const invGrantRec = recorded(['invgrant/cert-aux', 'invgrant/m', 'invgrant/n', 'invgrant/aux'], () =>
  encodeInvitationGrant({
    invitation: INVITATION,
    inviterSk: AUTHORITY_SK,
    requester: decodedInvReq.device,
    request: decodedInvReq.request,
    roomSecret: ROOM_SECRET,
    now: NOW + 31,
    pqEk: decodedInvReq.pqEk,
  }),
)
const invGrantEvent = plain(invGrantRec.out)
const decodedInvGrant = decodeRoomAdmissionGrant(invGrantEvent, {
  invitation: INVITATION,
  requesterSk: REQ_SK,
  request: decodedInvReq.request,
  now: NOW + 31,
  pqSeed: EPH_PQ_SEED,
})
if (!decodedInvGrant || hex(decodedInvGrant.secret) !== hex(ROOM_SECRET)) {
  throw new Error('0-RTT PQ link admission decode mismatch')
}

const out = {
  protocolVersion: 'kithmoot/v1',
  nostrToolsVersion,
  groups: {
    pqSeal: [
      {
        name: 'mlkem768-kat',
        kind: 'positive',
        note: 'Deterministic FIPS 203 ML-KEM-768 keygen, encaps, decaps, and implicit rejection on mutated ciphertext',
        input: {
          dHex: hex(PQ_D),
          zHex: hex(PQ_Z),
          mHex: hex(PQ_M),
          mutatedCtByteIndex: 17,
          mutatedCtXorMask: 0x80,
        },
        output: {
          ekBase64: base64urlnopad.encode(kemPair.ek),
          ekSha256: pqSealCommitment(kemPair.ek),
          dkSha256: hex(await sha256Bytes(kemPair.dk)),
          ctBase64: base64urlnopad.encode(kemEnc.ct),
          ssHex: hex(kemEnc.ss),
          rejectedSsHex: hex(kemRejSs),
        },
      },
      {
        name: 'hybrid-seal-and-credential-pqseal',
        kind: 'positive',
        note: 'Credential with pqseal commitment tag and hybrid pq1. seal/open roundtrip',
        input: {
          roomId,
          createdAt: NOW,
          participantSkHex: hex(PARTICIPANT_SK),
          deviceSkHex: hex(DEVICE_SK),
          sealSkHex: hex(SEAL_SK),
          pqSeedHex: hex(PQ_SEED),
          senderSkHex: hex(AUTHORITY_SK),
          plaintext: '{"v":1,"secret":"test"}',
          credential: pqCredential,
          randomHex: sealDraw.randomHex,
        },
        output: {
          pqSealCommitment: credentialPqSeal(pqCredential),
          sealed: sealDraw.out,
        },
      },
      {
        name: 'pq-rekey-1462',
        kind: 'positive',
        note: 'Authority kind-1462 rekey sealed with hybrid ML-KEM-768 + classical seal key',
        input: {
          roomSecretHex: hex(ROOM_SECRET),
          authoritySkHex: hex(AUTHORITY_SK),
          deviceSkHex: hex(DEVICE_SK),
          sealSkHex: hex(SEAL_SK),
          pqSeedHex: hex(PQ_SEED),
          credential: pqCredential,
          nextEpoch: EPOCH_1.epoch,
          nextSecretHex: hex(EPOCH_1.secret),
          now: NOW + 10,
          randomHex: rekeyRec.randomHex,
        },
        output: {
          event: rekeyEvent,
          commit: rekeyCommit,
        },
      },
      {
        name: 'pq-split-rekey-1466',
        kind: 'positive',
        note: 'Split rekey producing primary kind-1462 and overflow shard kind-1466 verified against commit',
        input: {
          roomSecretHex: hex(ROOM_SECRET),
          authoritySkHex: hex(AUTHORITY_SK),
          device1SkHex: hex(DEVICE_SK),
          seal1SkHex: hex(SEAL_SK),
          pq1SeedHex: hex(PQ_SEED),
          credential1: pqCredential,
          device2SkHex: hex(DEV2_SK),
          seal2SkHex: hex(SEAL2_SK),
          pq2SeedHex: hex(PQ2_SEED),
          credential2: pqCredential2,
          nextEpoch: EPOCH_1.epoch,
          nextSecretHex: hex(EPOCH_1.secret),
          now: NOW + 15,
          maxBytes: 4200,
          randomHex: splitRec.randomHex,
        },
        output: {
          primaryEvent: splitPrimary,
          shardEvent: splitShard,
          commit: dev2Commit,
        },
      },
      {
        name: 'pq-epoch-request-grant',
        kind: 'positive',
        note: 'PQ epoch request (20468) and hybrid-sealed authority epoch grant (20469)',
        input: {
          roomSecretHex: hex(ROOM_SECRET),
          authoritySkHex: hex(AUTHORITY_SK),
          deviceSkHex: hex(DEVICE_SK),
          sealSkHex: hex(SEAL_SK),
          pqSeedHex: hex(PQ_SEED),
          credential: pqCredential,
          epoch: EPOCH_1.epoch,
          epochSecretHex: hex(EPOCH_1.secret),
          requestNow: NOW + 20,
          grantNow: NOW + 21,
          requestRandomHex: epochReqRec.randomHex,
          grantRandomHex: epochGrantRec.randomHex,
        },
        output: {
          requestEvent: epochReq,
          grantEvent: epochGrantEvent,
        },
      },
      {
        name: 'pq-member-epoch-request-grant',
        kind: 'positive',
        note: 'PQ member epoch request (20471) and hybrid-sealed member epoch grant (20472)',
        input: {
          roomSecretHex: hex(ROOM_SECRET),
          authoritySkHex: hex(AUTHORITY_SK),
          deviceSkHex: hex(DEVICE_SK),
          sealSkHex: hex(SEAL_SK),
          pqSeedHex: hex(PQ_SEED),
          credential: pqCredential,
          epoch: EPOCH_1.epoch,
          epochSecretHex: hex(EPOCH_1.secret),
          rekeyEvent,
          requestNow: NOW + 25,
          grantNow: NOW + 26,
          requestRandomHex: mReqRec.randomHex,
          grantRandomHex: mGrantRec.randomHex,
        },
        output: {
          requestEvent: mReqEvent,
          grantEvent: mGrantEvent,
        },
      },
      {
        name: 'pq-invitation-0rtt',
        kind: 'positive',
        note: '0-RTT ephemeral ML-KEM-768 link admission request (20466) and hybrid-sealed grant (20467)',
        input: {
          bearerHex: hex(INV_BEARER),
          inviterSkHex: hex(AUTHORITY_SK),
          requesterSkHex: hex(REQ_SK),
          ephPqSeedHex: hex(EPH_PQ_SEED),
          roomSecretHex: hex(ROOM_SECRET),
          requestNow: NOW + 30,
          grantNow: NOW + 31,
          requestRandomHex: invReqRec.randomHex,
          grantRandomHex: invGrantRec.randomHex,
        },
        output: {
          requestEvent: invReqEvent,
          grantEvent: invGrantEvent,
        },
      },
    ],
  },
}

async function sha256Bytes(u8) {
  const { sha256 } = await import('@noble/hashes/sha2')
  return sha256(u8)
}

writeFileSync(outPath, JSON.stringify(out, null, 2) + '\n')
console.log(`Wrote ${outPath}`)
