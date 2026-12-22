// Public entry point. See README.md for an API overview and EXTRACTION.md
// for where each export came from.

export { hexEquals, normaliseHex } from './hex.js'
export { verifyEventUncached, boundedEventVerifier } from './verify.js'
export type { UnsignedEvent, ParticipantIdentity } from './identity.js'
export { localIdentity } from './identity.js'

export { KINDS, REKEY_SHARD_KIND } from './kinds.js'
export type { DeviceCredential, AccessTier, AgentRule, RoomPolicy, KindredProof } from './types.js'

export type { RelayTransport } from './transport.js'

export {
  createDeviceCredential,
  verifyDeviceCredential,
  PERSON_CREDENTIAL_MAX_SECONDS,
  RestampedCredentialExpiryError,
} from './credential.js'
export type { CreateCredentialOptions, VerifyResult } from './credential.js'

export {
  SEAL_TAG,
  PQ_SEAL_TAG,
  PQ_SEAL_COMMITMENT_INFO,
  HYBRID_SEAL_INFO,
  PQ_SEAL_PREFIX,
  SEAL_LABELS,
  SENDER_TAG,
  sealSender,
  isSealPubkey,
  isPqSealCommitment,
  generateSealKey,
  generatePqSealKey,
  pqSealFromSeed,
  pqSealCommitment,
  parsePqSealEk,
  credentialSeal,
  credentialPqSeal,
  verifiedPqSealEk,
  sealTarget,
  hybridConversationKey,
  hybridSealTo,
  openHybridSealed,
  sealTo,
  openSealed,
  newerCredential,
} from './seal.js'
export type { SealKey, PqSealKey, PqSealDecryptKey, SealToOptions } from './seal.js'

export {
  ML_KEM_768_EK_BYTES,
  ML_KEM_768_DK_BYTES,
  ML_KEM_768_CT_BYTES,
  ML_KEM_768_SS_BYTES,
  ML_KEM_768_SEED_BYTES,
  initMlKemWasm,
  initMlKemWasm as initPqWasm,
  mlKemBackend,
  mlKemBackend as pqBackend,
  mlKem768CheckEk,
  mlKem768Keygen,
  mlKem768KeygenFromSeed,
  mlKem768Encaps,
  mlKem768Decaps,
  mlKem768DecapsFromSeed,
} from './ml-kem-768.js'

export { deriveScoped, SCOPED_LABEL_PATTERN } from './scoped.js'
export type { ScopedKeys } from './scoped.js'

export {
  createSubKeyCertificate,
  verifySubKeyCertificate,
  SUB_KEY_CERTIFICATE_SCOPE,
} from './sub-cert.js'
export type {
  CreateSubKeyCertificateOptions,
  VerifySubKeyCertificateOptions,
  VerifySubKeyCertificateResult,
} from './sub-cert.js'

export {
  generateRoomSecret,
  deriveRoom,
  encodeJoinUrl,
  decodeJoinUrl,
  parseRoomPolicy,
  ROOM_LABELS,
} from './room.js'

export {
  MAX_RELAY_HINTS,
  MAX_ICE_HINTS,
  MAX_NETWORK_HINT_LENGTH,
  isSafeRelayUrl,
  safeRelayUrls,
  isSafeIceUrl,
  safeIceUrls,
  assertNetworkHintBounds,
} from './network-hints.js'

export { sanitiseDisplayName, MAX_DISPLAY_NAME_LENGTH } from './display-name.js'

export {
  issueKindredProof,
  evaluateAccess,
  ACCESS_LABELS,
} from './access.js'
export type { IssueKindredProofOptions } from './access.js'

export {
  INVITATION_DELEGATION_TTL_SECONDS,
  MAX_INVITATION_DELEGATION_DEPTH,
  createRoomInvitation,
  roomInvitation,
  invitationAuthority,
  deriveInvitationId,
  encodeInvitationAccountProof,
  encodeInvitationRequest,
  decodeInvitationRequest,
  verifyInvitationDelegation,
  encodeInvitationGrant,
  decodeRoomAdmissionGrant,
  decodeOwnerApprovedRoomAdmissionGrant,
  decodeInvitationGrant,
  ROOM_ENDED_MESSAGE,
  encodeInvitationRetirement,
  decodeInvitationRetirement,
  decodeInvitationRetirementNotice,
  retirementError,
  hostRoomInvitation,
  requestRoomAdmissionCapability,
  requestOwnerApprovedRoomAdmission,
  requestRoomAdmission,
  INVITATION_LABELS,
} from './invitation.js'
export type {
  RoomInvitation,
  RoomInvitationHost,
  InvitationDelegation,
  RoomInvitationDelegate,
  RoomAdmission,
  OwnerApprovedRoomAdmission,
  OwnerApprovedRoomEpoch,
  EncodeInvitationAccountProofOptions,
  EncodeInvitationRequestOptions,
  InvitationRequest,
  DecodeInvitationRequestOptions,
  EncodeInvitationGrantOptions,
  DecodeInvitationGrantOptions,
  HostRoomInvitationOptions,
  EncodeInvitationRetirementOptions,
  RequestRoomAdmissionOptions,
} from './invitation.js'

export { encodeInvitationDecline, decodeInvitationDecline, InvitationDeclinedError } from './invitation-decline.js'
export type { EncodeInvitationDeclineOptions, InvitationDecline } from './invitation-decline.js'

export {
  encodePersistentInvitation,
  decodePersistentInvitation,
  requestPersistentRoomAdmission,
  PERSISTENT_INVITATION_LABELS,
} from './persistent-invitation.js'
export type { PersistentRoomAdmission } from './persistent-invitation.js'

export { withExpiration, isRoomEnds, requireRoomEnds, MAX_ROOM_ENDS_SECONDS } from './expiration.js'
export type { ExpirationDeadline } from './expiration.js'
export { isInvitationRelays, requireInvitationRelays, MAX_INVITATION_RELAYS } from './invitation-relays.js'
export {
  isStorageNodeBase,
  storageNodeFromBase,
  storageNodeServer,
  isInvitationStorage,
  requireInvitationStorage,
  MAX_INVITATION_STORAGE_NODES,
  MAX_STORAGE_NODE_URL_LENGTH,
} from './invitation-storage.js'
export type { StorageNode } from './invitation-storage.js'

export {
  MAX_ROOM_LINK_FRAGMENT_LENGTH,
  parseRoomLink,
  encodeRoomLink,
} from './link.js'
export type { RoomLink, RoomLinkOptions } from './link.js'
export { assertTorRoomTransport, assertV3OnionHostname, normaliseTorRelayUrl } from './tor-relays.js'

export {
  EPOCH_ID_INFO,
  EPOCH_KEY_INFO,
  MAX_EPOCH,
  EPOCH_REQUEST_KEY_INFO,
  generateEpochSecret,
  deriveEpoch,
  encodeRekeyEvent,
  encodeRekeyEvents,
  peekRekeyEvent,
  readMemberList,
  REPORT_UNKNOWN_EVERY_SECONDS,
  decodeRekeyEvent,
  decodeRekeyShardEvent,
  readRekeyCommit,
  HISTORY_WINDOW_SECONDS,
  MAX_HISTORY_EPOCHS,
  epochsInWindow,
  deriveEpochRequestKey,
  epochRequestAdmission,
  encodeEpochRequest,
  decodeEpochRequest,
  encodeEpochGrant,
  decodeEpochGrant,
  hostRoomEpoch,
  sealCredential,
  EpochRefusedError,
  requestRoomEpoch,
  canonicalAdmins,
  CHANNEL_NAME,
  RESERVED_CHANNELS,
  canonicalChannels,
  signChannels,
  verifyChannels,
  signAdmins,
  verifyAdmins,
  EPOCH_LABELS,
} from './epoch.js'
export type {
  RoomEpoch,
  EpochKeys,
  EncodeRekeyOptions,
  RekeyRecipient,
  RekeyNotice,
  RekeyShardBody,
  RekeyShardNotice,
  PeekRekeyOptions,
  DecodeRekeyOptions,
  DecodeRekeyShardOptions,
  LeftEpoch,
  EpochRequestAdmissionOptions,
  EncodeEpochRequestOptions,
  DecodeEpochRequestOptions,
  EpochRequest,
  EpochRefusal,
  EncodeEpochGrantOptions,
  DecodeEpochGrantOptions,
  EpochGrant,
  HostRoomEpochOptions,
  RequestRoomEpochOptions,
  SignAdminsOptions,
  SignChannelsOptions,
  VerifyChannelsOptions,
  VerifyAdminsOptions,
} from './epoch.js'

export {
  DEFAULT_REPLY_DELAY_MS,
  REFUSE_AGAIN_AFTER_SECONDS,
  MAX_REFUSALS_PER_MINUTE,
  REFUSAL_LIMITER_CAPACITY,
  RefusalLimiter,
  replyDelay,
} from './quiet-reply.js'
export type { ReplyDelayRange, ReplySchedule, RefusalLimiterOptions } from './quiet-reply.js'

export { EPOCH_COMMIT_PREFIX, epochCommitment, EPOCH_COMMIT_LABELS } from './epoch-commit.js'
export {
  MEMBER_EPOCH_KINDS,
  MEMBER_EPOCH_REQUEST_KEY_INFO,
  MAX_MEMBER_EPOCH_CHAIN,
  deriveMemberEpochRequestKey,
  readRekeyEvidence,
  encodeMemberEpochRequest,
  decodeMemberEpochRequest,
  encodeMemberEpochGrant,
  decodeMemberEpochGrant,
  hostMemberEpochDesk,
  memberEpochSource,
  requestMemberEpoch,
  MEMBER_EPOCH_LABELS,
} from './member-epoch.js'
export type {
  RekeyEvidence,
  EncodeMemberEpochRequestOptions,
  DecodeMemberEpochRequestOptions,
  MemberEpochRequest,
  EncodeMemberEpochGrantOptions,
  DecodeMemberEpochGrantOptions,
  MemberEpochGrant,
  HostMemberEpochDeskOptions,
  MemberEpochRequestOptions,
  MemberEpochSource,
} from './member-epoch.js'

export { deriveChannel, CHANNEL_ID_INFO, CHANNEL_KEY_INFO, MAX_CHANNEL_NAME_LENGTH, CHANNEL_LABELS } from './channel.js'

export {
  LANES,
  LANE_MEANING,
  LANE_LABEL,
  LANE_GLYPH,
  isLane,
  laneOfRelayUrl,
  laneOfRelays,
  weakestLane,
  isDowngrade,
} from './lane.js'
export type { Lane } from './lane.js'

// Opt-in live persistent capability exchange; host lifecycle and epoch gates remain required.
export * from "./live-persistent-admission.js"
