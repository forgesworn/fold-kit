#!/usr/bin/env node
// Real-tarball consumer smoke test: `npm pack`, install the tarball into a
// scratch directory alongside the peer dependencies, and import every
// export from all entry points. See EXTRACTION.md for the extraction this
// check belongs to.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync, rmSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const root = process.cwd()
const pkg = JSON.parse(execFileSync('node', ['-e', 'console.log(JSON.stringify(require("./package.json")))'], { cwd: root, encoding: 'utf8' }))

console.log('tarball-smoke: npm pack')
const before = new Set(readdirSync(root).filter((f) => f.endsWith('.tgz')))
execFileSync('npm', ['pack'], { cwd: root, stdio: 'inherit' })
const after = readdirSync(root).filter((f) => f.endsWith('.tgz') && !before.has(f))
if (after.length !== 1) throw new Error(`expected exactly one new .tgz, found ${after.length}`)
const tarball = join(root, after[0])

const scratch = mkdtempSync(join(tmpdir(), 'fold-kit-smoke-'))
try {
  console.log(`tarball-smoke: installing into ${scratch}`)
  writeFileSync(
    join(scratch, 'package.json'),
    JSON.stringify(
      {
        name: 'fold-kit-smoke',
        private: true,
        type: 'module',
        dependencies: {
          '@forgesworn/fold-kit': tarball,
          'nostr-tools': pkg.devDependencies['nostr-tools'],
          '@noble/hashes': pkg.devDependencies['@noble/hashes'],
          '@noble/curves': pkg.devDependencies['@noble/curves'],
        },
      },
      null,
      2,
    ),
  )
  execFileSync('npm', ['install', '--no-audit', '--no-fund'], { cwd: scratch, stdio: 'inherit' })

  writeFileSync(
    join(scratch, 'smoke.mjs'),
    `
import * as main from '@forgesworn/fold-kit'
import * as lane from '@forgesworn/fold-kit/lane'
import * as mls from '@forgesworn/fold-kit/mls-admission'
import * as evidence from '@forgesworn/fold-kit/persistent-invitation-evidence'
import * as nodeRoom from '@forgesworn/fold-kit/node-room'
import * as migration from '@forgesworn/fold-kit/node-migration'
import { readFileSync } from 'node:fs'
for (const name of ['requestPersistentRoomAdmissionEvidence', 'revalidatePersistentInvitationEvidence', 'revalidatePersistentInvitationSource', 'PersistentInvitationEvidenceQueryError', 'MAX_PERSISTENT_INVITATION_EVIDENCE_EVENTS', 'MAX_PERSISTENT_INVITATION_EVENT_BYTES', 'MAX_PERSISTENT_INVITATION_EVIDENCE_BYTES', 'MAX_PERSISTENT_INVITATION_EVIDENCE_DELIVERIES', 'MAX_PERSISTENT_INVITATION_EVIDENCE_VERIFICATIONS']) {
  if (!(name in evidence)) throw new Error('missing packaged evidence export ' + name)
}

const expectedMain = ${JSON.stringify([
      'hexEquals', 'normaliseHex', 'verifyEventUncached', 'boundedEventVerifier', 'localIdentity',
      'KINDS', 'createDeviceCredential', 'verifyDeviceCredential', 'PERSON_CREDENTIAL_MAX_SECONDS', 'RestampedCredentialExpiryError',
      'generateRoomSecret', 'deriveRoom', 'encodeJoinUrl', 'decodeJoinUrl', 'parseRoomPolicy', 'ROOM_LABELS',
      'MAX_RELAY_HINTS', 'MAX_ICE_HINTS', 'MAX_NETWORK_HINT_LENGTH', 'isSafeRelayUrl', 'safeRelayUrls',
      'isSafeIceUrl', 'safeIceUrls', 'assertNetworkHintBounds', 'sanitiseDisplayName', 'MAX_DISPLAY_NAME_LENGTH',
      'issueKindredProof', 'evaluateAccess', 'ACCESS_LABELS',
      'INVITATION_DELEGATION_TTL_SECONDS', 'MAX_INVITATION_DELEGATION_DEPTH', 'createRoomInvitation', 'roomInvitation',
      'deriveInvitationId', 'encodeInvitationAccountProof', 'encodeInvitationRequest', 'decodeInvitationRequest', 'verifyInvitationDelegation',
      'encodeInvitationGrant', 'decodeRoomAdmissionGrant', 'decodeInvitationGrant', 'ROOM_ENDED_MESSAGE',
      'encodeInvitationRetirement', 'decodeInvitationRetirement', 'decodeInvitationRetirementNotice', 'retirementError',
      'hostRoomInvitation', 'requestRoomAdmissionCapability', 'requestRoomAdmission', 'INVITATION_LABELS',
      'encodePersistentInvitation', 'decodePersistentInvitation', 'requestPersistentRoomAdmission', 'PERSISTENT_INVITATION_LABELS',
      'withExpiration', 'isRoomEnds', 'requireRoomEnds', 'MAX_ROOM_ENDS_SECONDS',
      'isInvitationRelays', 'requireInvitationRelays', 'MAX_INVITATION_RELAYS',
      'isStorageNodeBase', 'storageNodeFromBase', 'storageNodeServer', 'isInvitationStorage', 'requireInvitationStorage', 'MAX_INVITATION_STORAGE_NODES', 'MAX_STORAGE_NODE_URL_LENGTH',
      'MAX_ROOM_LINK_FRAGMENT_LENGTH', 'parseRoomLink', 'encodeRoomLink',
      'EPOCH_ID_INFO', 'EPOCH_KEY_INFO', 'MAX_EPOCH', 'EPOCH_REQUEST_KEY_INFO', 'generateEpochSecret', 'deriveEpoch',
      'encodeRekeyEvent', 'peekRekeyEvent', 'decodeRekeyEvent', 'HISTORY_WINDOW_SECONDS', 'MAX_HISTORY_EPOCHS', 'epochsInWindow', 'deriveEpochRequestKey', 'epochRequestAdmission',
      'encodeEpochRequest', 'decodeEpochRequest', 'encodeEpochGrant', 'decodeEpochGrant', 'hostRoomEpoch',
      'EpochRefusedError', 'requestRoomEpoch', 'DEFAULT_REPLY_DELAY_MS', 'REFUSE_AGAIN_AFTER_SECONDS', 'MAX_REFUSALS_PER_MINUTE', 'REFUSAL_LIMITER_CAPACITY', 'RefusalLimiter', 'replyDelay', 'canonicalAdmins', 'CHANNEL_NAME', 'RESERVED_CHANNELS',
      'canonicalChannels', 'signChannels', 'verifyChannels', 'signAdmins', 'verifyAdmins', 'EPOCH_LABELS',
      'deriveChannel', 'CHANNEL_ID_INFO', 'CHANNEL_KEY_INFO', 'MAX_CHANNEL_NAME_LENGTH', 'CHANNEL_LABELS',
      'deriveScoped', 'SCOPED_LABEL_PATTERN',
      'parseLivePersistentEvent', 'encodeLivePersistentDescriptor', 'decodeLivePersistentDescriptor',
      'encodeLivePersistentRequest', 'decodeLivePersistentRequest',
      'encodeLivePersistentAnswer', 'decodeLivePersistentAnswer',
      'LIVE_PERSISTENT_REQUEST_SECONDS', 'LIVE_PERSISTENT_RESPONSE_SECONDS', 'LIVE_PERSISTENT_ADMISSION_LABELS',
      'createSubKeyCertificate', 'verifySubKeyCertificate', 'SUB_KEY_CERTIFICATE_SCOPE',
      'LANES', 'LANE_MEANING', 'LANE_LABEL', 'LANE_GLYPH', 'isLane', 'laneOfRelayUrl', 'laneOfRelays', 'weakestLane', 'isDowngrade',
      'REKEY_SHARD_KIND', 'ML_KEM_768_EK_BYTES', 'ML_KEM_768_DK_BYTES', 'ML_KEM_768_CT_BYTES', 'ML_KEM_768_SS_BYTES', 'ML_KEM_768_SEED_BYTES',
      'initMlKemWasm', 'mlKemBackend', 'mlKem768CheckEk', 'mlKem768Keygen', 'mlKem768KeygenFromSeed', 'mlKem768Encaps', 'mlKem768Decaps', 'mlKem768DecapsFromSeed',
      'PQ_SEAL_TAG', 'PQ_SEAL_PREFIX', 'pqSealFromSeed', 'pqSealCommitment', 'encodeRekeyEvents', 'readRekeyCommit', 'decodeRekeyShardEvent',
    ])}
const expectedLane = ${JSON.stringify(['LANES', 'LANE_MEANING', 'LANE_LABEL', 'LANE_GLYPH', 'isLane', 'laneOfRelayUrl', 'laneOfRelays', 'weakestLane', 'isDowngrade'])}

const expectedMls = ["MLS_ADMISSION_LABELS", "MLS_ADMISSION_PLAINTEXT_BYTES", "MLS_ADMISSION_CIPHERTEXT_CHARACTERS", "encodeMlsInvitationV4", "readMlsInvitationV4", "mlsAdmissionProofTemplatesV4", "encodeMlsAdmissionRequestV4", "decodeMlsAdmissionRequestV4", "readMlsAdmissionRequestV4", "encodeMlsAdmissionAnswerV4", "decodeMlsAdmissionAnswerV4", "readMlsAdmissionAnswerV4"]
let missing = []
for (const name of ['signNodeRoom', 'readNodeRoom', 'readNodeTurnPorts', 'encodeNodeRoomLink', 'parseNodeRoomLink', 'encodeNodeJoinRequest', 'decodeNodeJoinRequest', 'encodeNodeJoinAnswer', 'decodeNodeJoinAnswer', 'verifyNodeRoomGrant', 'withNodeRoomExpiration', 'signNodeClosure', 'readNodeClosure', 'recoverNodeClosure', 'readNodeCloseReceipt']) if (!(name in nodeRoom)) missing.push('node-room:' + name)
for (const name of expectedMain) if (!(name in main)) missing.push('main:' + name)
for (const name of expectedLane) if (!(name in lane)) missing.push('lane:' + name)
for (const name of expectedMls) if (!(name in mls)) missing.push('mls:' + name)
if (missing.length > 0) {
  console.error('tarball-smoke: missing exports: ' + missing.join(', '))
  process.exit(1)
}

for (const name of ['signNodeMigrationPreparation', 'readNodeMigrationPreparation', 'signNodeMigrationReady', 'readNodeMigrationReady', 'signNodeMigrationCommit', 'readNodeMigrationCommit', 'encodeNodeMigrationFrames', 'readNodeMigrationFrame', 'NodeMigrationFrameReceiver', 'nodeMigrationDigest']) if (typeof migration[name] !== 'function') throw new Error('missing packaged migration export ' + name)
const migrationVector = JSON.parse(readFileSync(new URL('./node_modules/@forgesworn/fold-kit/vectors/node-migration-vectors.json', import.meta.url), 'utf8'))
if (migration.readNodeMigrationCommit(migrationVector.commit, migrationVector.now + 3, migrationVector.preparation.pubkey)?.ready.length !== 3) throw new Error('packaged migration decision did not verify')
const receiver = new migration.NodeMigrationFrameReceiver()
const assembled = migration.encodeNodeMigrationFrames(migrationVector.commit).map(frame => receiver.push(frame, migrationVector.preparation.pubkey, migrationVector.now)).filter(Boolean)
if (assembled.length !== 1 || assembled[0].id !== migrationVector.commit.id) throw new Error('packaged migration fragments did not reassemble')
// One real call through each entry point, not just a presence check.
const nodeVector = JSON.parse(readFileSync(new URL('./node_modules/@forgesworn/fold-kit/vectors/node-room-vectors.json', import.meta.url), 'utf8'))
const nodeRecord = nodeRoom.parseNodeRoomLink(nodeVector.link, nodeVector.now)
if (!nodeRecord || nodeRoom.decodeNodeJoinAnswer({ node: nodeRecord, deviceSk: new Uint8Array(Buffer.from(nodeVector.keys.device, 'hex')), event: nodeVector.answer, requestId: nodeVector.request.requestId, requestExpiresAt: nodeVector.request.expiresAt, now: nodeVector.now + 2 })?.epochHint !== 3) throw new Error('packaged node admission did not verify')
const customNode = nodeRoom.parseNodeRoomLink(nodeVector.customPorts.link, nodeVector.now)
if (!customNode || JSON.stringify(customNode.turnUrls) !== JSON.stringify(nodeVector.customPorts.turnUrls) || nodeRoom.readNodeTurnPorts({ udpTcp: 443, tls: 5349 }) !== null) throw new Error('packaged signed node ports did not verify')
const room = main.deriveRoom(new Uint8Array(32).fill(7))
if (!/^[0-9a-f]{64}$/.test(room.roomId)) throw new Error('deriveRoom did not return a hex room id')
if (lane.laneOfRelayUrl('wss://relay.example') !== 'public') throw new Error('laneOfRelayUrl misbehaved')
const scoped = main.deriveScoped({ epoch: 0, id: room.roomId, key: room.roomKey }, 'smoke/v1/x')
if (!/^[0-9a-f]{64}$/.test(scoped.id)) throw new Error('deriveScoped did not return a hex id')

// Exercise the optional account proof through the installed tarball's public
// entry point, including its real signer and uncached request verification.
const identity = main.localIdentity(new Uint8Array(32).fill(8))
const requesterSk = new Uint8Array(32).fill(9)
const invitation = main.createRoomInvitation().invitation
const now = 1700000000
const groupHost = main.createRoomInvitation(true)
const groupSecret = new Uint8Array(32).fill(12)
const groupEvent = main.encodePersistentInvitation({ ...groupHost, roomSecret: groupSecret, now, relays: ['wss://fixed.example/'] })
const groupSource = evidence.revalidatePersistentInvitationSource({ event: groupEvent, invitation: groupHost.invitation, expectedRoomSecret: groupSecret })
const sourceReload = evidence.revalidatePersistentInvitationSource({ event: groupSource.event, invitation: groupHost.invitation, expectedRoomSecret: groupSecret })
if (groupSource.eventId !== groupEvent.id || sourceReload.event !== groupSource.event || sourceReload.admission.relays[0] !== 'wss://fixed.example/' || 'completion' in sourceReload) throw new Error('packaged single invitation source did not revalidate')
groupSource.admission.secret.fill(0)
sourceReload.admission.secret.fill(0)
let evidenceStopped = false
const groupEvidence = await evidence.requestPersistentRoomAdmissionEvidence({ invitation: groupHost.invitation, transport: {
  publish: async () => { throw new Error('evidence query published') }, close() {},
  subscribe(_filters, onEvent, onEose) { onEvent(groupEvent); onEose(); return () => { evidenceStopped = true } },
} })
const evidenceReload = evidence.revalidatePersistentInvitationEvidence({ evidence: JSON.parse(JSON.stringify(groupEvidence.evidence)), invitation: groupHost.invitation, expectedRoomSecret: groupSecret })
if (!evidenceStopped || evidenceReload.outcome.status !== 'admitted' || evidenceReload.outcome.admission.relays[0] !== 'wss://fixed.example/') throw new Error('packaged persistent invitation evidence did not revalidate')
const storageEvent = main.encodePersistentInvitation({ ...groupHost, roomSecret: groupSecret, now, storage: ['https://grove.example.net', 'http://127.0.0.1:8080'] })
const storageAdmission = main.decodePersistentInvitation(storageEvent, groupHost.invitation)
if (storageAdmission?.storage?.[1] !== 'http://127.0.0.1:8080' || storageAdmission.storageAt !== now || main.storageNodeFromBase('HTTPS://Grove.Example.net:443/').base !== 'https://grove.example.net' || main.isInvitationStorage(['https://a.example.net', 'https://a.example.net:8443']) || main.storageNodeServer('https://xn--a.example.net') !== 'xn--a.example.net' || main.storageNodeServer('https://grove.example.net/') !== undefined || main.MAX_INVITATION_STORAGE_NODES !== 8) throw new Error('packaged storage nodes did not round trip')
if (evidence.revalidatePersistentInvitationSource({ event: storageEvent, invitation: groupHost.invitation, expectedRoomSecret: groupSecret }).admission.storage?.length !== 2) throw new Error('packaged strict path dropped the storage nodes')
const proof = await main.encodeInvitationAccountProof({ invitation, identity, device: main.localIdentity(requesterSk).pubkey, now })
const event = main.encodeInvitationRequest({ invitation, requesterSk, participant: identity.pubkey, accountProof: proof, now })
const request = main.decodeInvitationRequest(event, { invitation, now })
if (request?.verifiedParticipant !== identity.pubkey) throw new Error('packaged invitation account proof did not verify')

const vector = JSON.parse(readFileSync(new URL('./node_modules/@forgesworn/fold-kit/vectors/mls-admission-v4.json', import.meta.url), 'utf8'))
const requestKey = new Uint8Array(Buffer.from(vector.requestSecretHex, 'hex'))
const mlsRequest = mls.decodeMlsAdmissionRequestV4({ fragment: vector.fragment, event: vector.requestEvent, localSecretKey: requestKey, side: 'joiner', now: vector.now })
const mlsAnswer = mls.decodeMlsAdmissionAnswerV4({ fragment: vector.fragment, request: mlsRequest, event: vector.allowEvent, requestSecretKey: requestKey, now: vector.now })
if (mls.readMlsAdmissionAnswerV4(mlsAnswer).digest !== vector.allowDigest) throw new Error('packaged MLS Allow evidence did not verify')
const pqVectors = JSON.parse(readFileSync(new URL('./node_modules/@forgesworn/fold-kit/vectors/pq-seal-vectors.json', import.meta.url), 'utf8'))
if (!pqVectors?.groups?.pqSeal?.length) throw new Error('packaged pq-seal-vectors.json is missing')
console.log('tarball-smoke: all ' + expectedMain.length + ' main exports and ' + expectedLane.length + ' lane exports and ' + expectedMls.length + ' MLS exports present and callable')
`,
  )
  execFileSync('node', ['smoke.mjs'], { cwd: scratch, stdio: 'inherit' })
  console.log('tarball-smoke: ok')
} finally {
  rmSync(scratch, { recursive: true, force: true })
  rmSync(tarball, { force: true })
}
