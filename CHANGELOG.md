# Changelog

This kit is pre-1.0 (see AGENTS.md "Release Notes"); a behaviour change on
`main` is still called out here, because `createDeviceCredential` is a
byte-identical copy of a KithMoot function (see EXTRACTION.md) and this is
the one place its behaviour has deliberately diverged.

## 0.18.0

- Post-quantum hybrid encryption (`secp256k1 + FIPS 203 ML-KEM-768`) for ordinary rooms with zero new third-party dependencies:
  - Embedded `#![no_std]` Rust 17 KiB WASM backend (`initMlKemWasm()`) with constant-time pure TypeScript fallback (`ml-kem-768-pure.ts`).
  - Hybrid `pq1.<b64u(ct)>.<nip44>` sealing (`sealTo`, `openSealed`), credential-bound `pqseal` SHA-256 commitments (`createDeviceCredential({ pqSeal })`, `credentialPqSeal`), split `REKEY_SHARD_KIND` (`1466`) overflow rekeys (`encodeRekeyEvents`, `decodeRekeyShardEvent`, `readRekeyCommit`), PQ epoch/member catch-up grants, and 0-RTT ephemeral PQ link admissions (`requestRoomAdmission` / `encodeInvitationRequest`).
  - Cross-implementation conformance vectors in `vectors/pq-seal-vectors.json`.
- Owner-approved grants may name the keeper's epoch desk (`desk: 'authority'`)
  and carry the room's earlier epochs (`passed`) on `OwnerApprovedRoomEpoch`.
  Both are optional. A grant without them is unchanged, and older readers
  ignore them. The decoder refuses a grant whose `passed` holds epoch 0, more
  than 16 epochs, a duplicate, an epoch at or after the granted one, or a
  `leftAt` outside `rotatedAt` to the grant or the history window. The encoder
  drops epochs the window no longer covers and throws on the rest.
- `InvitationRequest.createdAt` is the request event's `created_at`.
- `hostRoomEpoch({ requireKnown: true })` consults `known` on every request,
  not only after a removal. It is for a room that changed to asking first after
  a link that carried its epoch-0 key. There, holding that key proves nothing.
- `vectors/owner-approved-invitation-vectors.json` gains a `keeperDesk`
  group, and the file now ships in the package.

- Add version 7 short node-room links: the same signed descriptor in compact
  binary, about 260 to 300 characters for a plain room. `parseNodeRoomLink`
  reads both versions; `longNodeRoomLink` restores the version 6 form for
  storage; `inspectNodeRoomLink` tells an ended or early link from a broken one.
- Add an explicit existing-room node profile preserving the original room ID,
  root authority, destruct setting and client file policy.
- Add signed preparation, per-session readiness and commitment codecs, with
  shared TypeScript and Android migration fixtures. Runtime migration remains
  the embedding's responsibility; this change alone moves no rooms.

## 0.16.1

- Add encrypted version 6 node retirement, bound to the descriptor and close
  operation, without constructing a legacy bearer invitation.
- Verify a node completion receipt using only its paired public service key
  and random operation id after room self-destruct.
- Add deterministic retirement vectors and preserve all 0.16.0 vector bytes.

## 0.16.0

- Add opt-in signed node descriptors and ask-only version 6 links.
- Add sealed node admission requests, admitted answers and refusals, with
  device credential, room/node binding and active grant verification.
- Add rolling node-room NIP-40 expiry and deterministic cross-client vectors.
- Resolve optional expiration callbacks when signing, including long-lived
  epoch responders, while preserving fixed and absent expiry behaviour.
- Add explicit keeper closure proofs and separate node completion receipts;
  a grant reset or a node refusal alone cannot authorise device deletion.
- Existing link versions and moved primitive behaviour remain unchanged.

## 0.15.0

### Added

- Room authority in links: a version 5 link is a member's temporary link for
  a room somebody else started. Its `h` is the member's own fresh inviter
  key, which answers requests to join; its new `o` names the room's
  authority, the key that signs the room's rekeys and that every member
  already pinned. Before this, a member's own link made its inviter the
  newcomer's authority, so in a room that had rekeyed the newcomer's epoch
  requests were refused and it never caught up; and a room whose link-maker
  had gone shut to new devices 12 hours later, when the last delegation ran
  out.
- `RoomInvitation.authority` (optional, lower-case hex) and
  `invitationAuthority(invitation)`, which returns it or else `inviter`.
  `parseRoomLink` reads version 5 and `encodeRoomLink` writes it whenever
  `authority` is set and differs from `inviter`.
- Version 5 is new rather than an extra field on version 2 so that a client
  that does not know it refuses the link ("unsupported version") instead of
  joining with the wrong authority and stalling. A link whose inviter is the
  authority is written as version 2 or 3, byte for byte as before. A version
  5 link must carry `o` as 32-byte hex different from `h`; anything else is
  malformed. A group (v3) link cannot name another authority: a member's link
  only ever asks, and `encodeRoomLink` throws on `persistent` with one.
- Vectors: `linkAuthority` in `vectors/fold-vectors.json`.

## 0.14.0

### Added

- Room storage nodes: the group storage nodes a room keeps its files on,
  carried in its signed group invitation (kind 1463) so a client uploads to
  the group's own nodes instead of a public server.
  `encodePersistentInvitation` takes an optional `storage`: zero to eight
  canonical node base URLs on distinct hosts, else it throws. The encrypted v3
  body carries them last, after `relays` (key order `v, room, secret, ends,
  destruct, relays, storage`; the version stays 3, so every lenient reader,
  including shipped Android, ignores the key). `[]` says the room's authority
  withdrew every node; a body without the key says nothing about nodes.
  With no `storage`, the event is byte-identical to 0.13.0's.
- An entry is a base URL and nothing else. Canonical is a grammar, pinned by
  `vectors/storage-vectors.json`: `https`, or `http` only for `localhost`, a
  `127.x.y.z` address or an onion v3 host; lower-case host; no default port,
  trailing slash, user info, query or fragment; at most 256 characters; a host
  ending in a number must be four plain decimal octets. The grammar alone
  decides on the wire: no URL parser is consulted, so every client gets the
  same answer, `xn--` labels included (valid Punycode or not). New exports:
  `storageNodeFromBase` (an operator's URL to `{ base, server }`),
  `storageNodeServer` (the `server` of a canonical base, by grammar alone, for
  a client that must not need a URL parser), `isStorageNodeBase`, `isInvitationStorage`, `requireInvitationStorage`,
  `MAX_INVITATION_STORAGE_NODES` (8), `MAX_STORAGE_NODE_URL_LENGTH` (256) and
  the `StorageNode` type.
- `decodePersistentInvitation` returns `storage` and `storageAt` (the
  `created_at` of the copy whose list stood; a client uses it as the record's
  version), and returns null for the whole envelope on a malformed list.
  `requestPersistentRoomAdmission` keeps the list of the newest signed copy
  that names any, `[]` included; a copy without the key says nothing, and on
  equal timestamps the first heard stays. Relays and storage merge
  independently.
- The strict evidence path (`persistent-invitation-evidence`) accepts the new
  key and merges it the same way. Two newest copies of one second that
  disagree hold with the new reason `conflicting-storage`, and
  `PersistentInvitationContributors` gains an optional `storage`, present
  exactly when a copy names storage, so a room with none has contributors
  byte-identical to 0.13.0's and a stored proof still reads back unchanged.
  Compatibility with 0.13.0 strict readers is only partial. A live query on
  0.13.0 skips a copy it does not know, so with a plain copy beside it the room
  still admits (the vector `storage-strict-old-reader`), and with only a
  storage copy it reads as unavailable. But evidence that 0.14.0 retained
  holds every valid copy, the storage copy included, and 0.13.0's
  `revalidatePersistentInvitationEvidence` throws on a carrier it cannot read,
  plain copy or not. So evidence stored by 0.14.0 cannot be read by 0.13.0: a
  stale tab, a cached older bundle or a rollback meets it. Keep older readers
  off evidence a newer version stored, or isolate each read failure.
- `vectors/storage-vectors.json` (`npm run generate-storage`).
- `hostRoomEpoch` takes `oneTimeSender`, passed to every grant the desk
  writes. Off by default; off, every grant is byte-identical to 0.13.0's.

### Fixed

- `requestPersistentRoomAdmissionEvidence` no longer fails a room on repeats,
  strangers or junk. It charged every delivered event, before de-duplicating
  and before checking the author, kind and `d` tag, against the 64 retained
  events and 256 KiB, and one malformed or oversized event failed the whole
  query. A room on four relays whose keeper had republished 17 times failed to
  load, and any relay could fail a query with one oversized event or 64 events
  of another author. Now a delivery is only counted against a new bound,
  `MAX_PERSISTENT_INVITATION_EVIDENCE_DELIVERIES` (512, which bounds parse
  work). An event that is malformed, or out of scope (not the inviter, not
  kind 1463 or 1461, not exactly one `d` tag naming the invitation), is dropped
  without crypto, as is an exact repeat or another carrier under an id already
  held (the held event was verified, so its signed fields are the same).
  Signature checks have their own bound,
  `MAX_PERSISTENT_INVITATION_EVIDENCE_VERIFICATIONS` (128: 64 retained events
  plus 64 in-scope events that fail). Those are checks charged, not Schnorr
  verifications: a retained retirement is verified twice and the finished query
  revalidates what it kept, so a query that succeeds can do up to 128 + 64,
  while a hostile relay can cause at most 128. Nothing is truncated: a 65th
  unique valid authority event, 256 KiB of retained carriers, more than 512
  deliveries or more than 128 signature checks still fail the query.
- An in-scope event over the evidence size limits (16,384 bytes, 64 tags, eight
  strings in a tag) can never be retained, so it is checked rather than
  dropped unseen: one hash and one signature check, charged to the same bound
  of 128. If the authority signed it, the query fails with `invitation evidence
  query refused an event signed by the authority that exceeds the evidence size
  limits`, because it may be a retirement or a newer list the query cannot
  hold. If it only claims the authority's key it is dropped, and a repeat costs
  nothing. Before this fix such an event also failed the query, as any
  oversized event did; failing only for the authority's own is the change.
- Error messages. Gone from this query: `conflicting duplicate invitation event
  identity` (a second carrier under a held id is now dropped, since the held
  one was verified), and the carrier errors `oversized evidence event`,
  `invalid or oversized evidence event`, `invalid or oversized evidence tag`,
  `invalid evidence field`, `invalid evidence record` and the like (a malformed
  delivery is now dropped). New: `invitation evidence query capacity exceeded:
  too many deliveries`, `...: too many signature checks` and the size-limit
  refusal above. Unchanged: `invitation evidence query capacity exceeded` for a
  retained-event or retained-byte overflow. The revalidators still throw the
  carrier errors, and the evidence format and its limits are unchanged, so
  stored evidence revalidates exactly as before.
- `encodePersistentInvitation` throws when the event it would sign exceeds
  those size limits (only possible with very long relay URLs: 27,813 bytes at
  eight 2,048-character relays), so the authority cannot sign what the strict
  reader must refuse. `encodeInvitationRetirement` is unchanged: its body and
  tags are fixed and small, so it cannot exceed them.

## 0.13.0

### Added

- One-time senders for rekeys (1462) and authority grants (20469):
  `oneTimeSender` on `encodeRekeyEvent` and `encodeEpochGrant` seals every
  copy from a fresh key named in a `from` tag, so a later copy of the
  authority's key no longer opens past copies. Off by default; off, events
  are byte-identical to 0.12.0. Readers (`decodeRekeyEvent`,
  `decodeEpochGrant`) open either form now, through the new `sealSender`
  (also exported, with `SENDER_TAG`). Turn writers on only once these readers
  have shipped everywhere. See docs/seal-key.md, "One-time senders"; vectors
  in `seal-vectors.json`.

## 0.12.0

### Fixed

- Live invitation hosts resend the same signed grant on a fresh duplicate
  request. This repairs a lost ephemeral grant, including when its first
  publication precedes the guest's subscription. Approval and successful
  publication observers run once; concurrent retries coalesce. Retry sends
  retain quiet delays and recheck freshness and authority. The 256-entry
  decision cache retains pending and declined requests rather than evicting
  live decisions; close and retirement stop outstanding work.

### Changed

- `hostRoomEpoch` answers quietly by default: every grant and refusal waits
  a random `replyDelayMs` (default `[500, 2000]` ms), a participant is sent
  a `removed` or `closed` refusal at most once per `refuseAgainAfter`
  (default 3600 s) and `unknown` at most once per `reportUnknownEvery`
  (60 s), and no more than `maxRefusalsPerMinute` (20) refusals go out in
  any minute. Grants are never limited. A removed member holding the room
  key could otherwise ask with fresh requests and time each signed reply.
  A requester refused inside the window now times out with the plain
  "not answering" error instead of `EpochRefusedError`. Callers and tests
  that need the old instant reply pass `replyDelayMs: [0, 0]`.

### Added

- `hostRoomInvitation` options `grantDelayMs` and `coordinate`, off by
  default: a jittered wait before automatic grants, and a coordinated mode
  in which delegated devices stand down when another responder's grant to
  the same requester appears. `random` and `schedule` are injectable on both
  desks.
- `RefusalLimiter`, `replyDelay`, `DEFAULT_REPLY_DELAY_MS`,
  `REFUSE_AGAIN_AFTER_SECONDS`, `MAX_REFUSALS_PER_MINUTE`,
  `REFUSAL_LIMITER_CAPACITY`, and the `ReplyDelayRange`, `ReplySchedule`
  and `RefusalLimiterOptions` types. See `docs/quiet-replies.md`.

The retry repair and quiet-reply controls leave existing events, tags, kinds
and vectors unchanged. Consumers upgrading from npm 0.10.0 also receive the
account-signed invitation proofs and bounded request lifecycle described under
0.11.0 below; 0.11.0 was not published to npm.

## 0.11.0

### Added

- Optional account-signed invitation proofs, bound to the invitation, pinned
  inviter, request device and timestamp. `encodeInvitationAccountProof` checks
  the matching signer's returned signature and context. The proof remains
  inside the bearer-encrypted request; it must never be published separately.
- `InvitationRequest.verifiedParticipant`, set only after fresh verification.
  `participant` remains an unverified claim. Consumers must use the verified
  field for automatic admission based on an invited account.
- Matching `identity` and cancellation `signal` options for
  `requestRoomAdmissionCapability`, with known-answer proof vectors and a
  packaged-consumer proof round trip.

### Changed

- Signing and relay waiting share one deadline capped at the 90-second request
  freshness window. Cancellation, retirement and expiry suppress late signing
  and retries; a host rechecks freshness after an awaited admission decision.
- Request helpers clone and erase their own exchange key while preserving the
  caller's key and the admitted responder's retained delegation key.
- Browser size budgets cover measured growth of 2,725 minified bytes and
  729 gzip bytes over 0.10, with no new dependency. CI checks browser bundles
  and a real installed tarball as well as protocol/unit tests.

Without an account proof, the existing request and grant wire formats remain
unchanged. This additive API does not repair a consumer that still trusts an
unverified `participant` claim.

## 0.9.0

### Added

- Self-destructing rooms (`docs/room-destruct.md`):
  `encodePersistentInvitation({ destruct: true })` writes `"destruct": true`
  inside the encrypted group invitation body, after `ends`; `ends` is not
  required. `decodePersistentInvitation` returns
  `PersistentRoomAdmission.destruct` and refuses the envelope when the field
  is present and not `true`. `requestPersistentRoomAdmission` keeps
  `destruct` if any valid signed copy carries it, in either order, as it
  keeps the earliest end.
- `encodeInvitationRetirement({ ended: true, destruct: true })` writes
  `{"v":1,"ended":true,"destruct":true}` and throws on `destruct` without
  `ended`. `decodeInvitationRetirementNotice` now returns
  `{ ended: boolean; destruct?: true }`, believing `destruct` only beside
  `ended`. The retirement content is plain JSON, as `ended` always was.
- `encodeRekeyEvent({ closed: true, destruct: true })` writes
  `"destruct": true` inside the encrypted body, after `closed`, and throws
  on `destruct` without `closed`. `RekeyNotice.destruct`
  (`decodeRekeyEvent`) and `RekeyEvidence.destruct` (`readRekeyEvidence`)
  report it only on a closing body; on an open rekey the flag is dropped
  and the rekey still read.
- Vectors: `vectors/destruct-vectors.json` (`npm run generate-destruct`).

### Changed

- `decodePersistentInvitation` refuses a group invitation whose body
  carries `destruct` as anything but `true`. No released writer produces
  one.

Without the flag, or with it `false`, every event is byte-identical to
0.8.0's. A 0.8.0 reader ignores the flag: it admits to a self-destructing
room, reads its retirement as an ended room and its closure as a close, and
ends the room the old way.

## 0.8.0

### Added

- Scheduled rekeys (`docs/scheduled-rekey.md`): `encodeRekeyEvent({
  scheduled: true })` writes `"scheduled": true` inside the encrypted rekey
  body, so a client can move to the new epoch without announcing it. The
  encoder throws when it is combined with a removal or a close.
  `RekeyNotice.scheduled` (`decodeRekeyEvent`) and `RekeyEvidence.scheduled`
  (`readRekeyEvidence`) report it only when nobody was removed and the room
  stays open.
- The history window: `HISTORY_WINDOW_SECONDS` (30 days),
  `MAX_HISTORY_EPOCHS` (16) and `epochsInWindow(left, now)`, the left epochs
  a member goes on reading: those left within the window, newest first, at
  most 16.
- The authority's grant carries the window. `encodeEpochGrant({ passed })`
  writes the left epochs (`LeftEpoch`: `{ epoch, secret, leftAt }`) as
  `passed: [{ epoch, secret, left }]`, oldest first, and throws on more than
  16, epoch 0, an epoch not below the one granted, a doubled epoch, a bad
  secret or a bad time. `hostRoomEpoch({ past })` asks for them on every
  grant, keeps the window's and leaves out anything the encoder would refuse.
  `decodeEpochGrant` returns them as `EpochGrant.passed`, and drops a
  malformed list while keeping the grant.
- Vectors: `vectors/schedule-vectors.json` (`npm run generate-schedule`).

### Changed

- `EpochGrant.passed` and `MemberEpochGrant.passed` are now
  `Array<RoomEpoch & { leftAt?: number }>`, and `decodeMemberEpochGrant`
  sets `leftAt` from the `created_at` of the authority's rekey out of each
  passed epoch.

A rekey without the marker, and a grant without `passed`, is byte-identical
to 0.7.0's. A 0.7.0 reader ignores both fields: it announces a scheduled
rekey as any other, and reads the current epoch from a grant that carries
the window.

## 0.7.0

### Added

- Seal keys (`docs/seal-key.md`): healing after a device key is copied.
  `createDeviceCredential({ seal })` appends `["seal", <x-only pubkey>]` to
  the credential, under the participant's signature. `encodeRekeyEvent`
  takes recipients as `{ device, credential }` as well as bare devices
  (`RekeyRecipient`), `encodeEpochGrant` and `encodeMemberEpochGrant` take
  `credential`, and each copy is sealed to that credential's seal key when it
  names one. `decodeRekeyEvent`, `decodeEpochGrant` and
  `decodeMemberEpochGrant` take `sealSks`, and `requestRoomEpoch` and
  `memberEpochSource` take a `sealSks()` getter; each tries the seal keys,
  then the device key. `hostRoomEpoch` and `hostMemberEpochDesk` take
  `credentialFor(device)` and seal each answer to the newer of that and the
  credential the request carries (`sealCredential`). New in `seal.ts`:
  `SEAL_TAG`, `isSealPubkey`, `generateSealKey`, `credentialSeal`,
  `sealTarget`, `sealTo`, `openSealed`, `newerCredential`.
- Vectors: `vectors/seal-vectors.json` (`npm run generate-seal`).

### Changed

- `decodeRekeyEvent`: a copy for this device that none of its keys opens is
  read as no copy (the notice without `secret`), rather than the whole rekey
  reading as null. A session asked the authority either way; it now also
  learns who was removed.

With no seal key anywhere, every event is byte-identical to 0.6.0's.

## 0.6.0

### Changed

- The known-members gate (#207). The epoch desks' admission proof is made
  under the epoch-0 room key, which a removed member keeps, so a removed
  person could ask again under a fresh participant key and be handed the
  current epoch. Once a room has removed anybody, `hostRoomEpoch` and
  `hostMemberEpochDesk` now grant only to participants for which the new
  `known(participant)` option says yes, and report anybody else through
  `onUnknown`: once per participant, and again every `reportUnknownEvery`
  seconds (default 60) while they keep asking. **A desk given no `known` lets nobody through after a
  removal**: wire `known` before taking this release. Rooms that have
  never removed anybody behave exactly as before.
- New refusal `'unknown'` (`EpochRefusal`): the authority's answer to a
  participant it does not know. Not final: `requestRoomEpoch` keeps asking,
  calls its new `onUnknown` once, and rejects with
  `EpochRefusedError('unknown')` only at its timeout. A decoder from 0.5.1
  reads it as no answer and keeps asking.

### Added

- `encodeRekeyEvent({ members })`: the authority's member list in the
  encrypted rekey body (after `commit`, before `keys`), removed
  participants dropped. Read as `RekeyNotice.members`,
  `RekeyEvidence.members` and `MemberEpochGrant.members`.
  `hostRoomEpoch({ members })` and `encodeEpochGrant({ members })` carry it
  in the authority's grant (`EpochGrant.members`). `readMemberList`.
  Omitted, every event is byte-identical to 0.5.1's.
- Vector `rekey-with-members` in `vectors/member-epoch-vectors.json`.

## 0.5.1

### Added

- `MemberEpochGrant.passed`: the epochs a member grant carried between the
  requester's and the one it hands over, oldest first, each proven by the
  next rekey in the chain as before. `requestRoomEpoch`'s grant carries it
  as an optional `passed` when a member answered. Wire unchanged; a
  consumer that ignores it behaves exactly as with 0.5.0. KithMoot uses it
  to read what was said in the epochs a returning device skipped, rather
  than reporting them lost.

## 0.5.0

### Added

- Member epoch catch-up: any current member can bring an admitted,
  non-removed device up to date while the authority is offline, and the
  device verifies the answer against the authority's signatures instead of
  trusting the member. See `docs/member-epoch-catch-up.md`.
  - `encodeRekeyEvent` takes an optional `commit: true`, which writes
    `commit: epochCommitment(roomId, epoch, secret)` into the encrypted
    body (key order `v, epoch, removed, by, closed, commit, keys`; the body
    version stays 1 and a 0.4.0 reader ignores the key). Without it the
    event is byte-identical to 0.4.0's.
  - New module `epoch-commit.ts`: `epochCommitment`, `EPOCH_COMMIT_PREFIX`.
  - New module `member-epoch.ts`: kinds 20471 (member epoch request) and
    20472 (member epoch grant) as `MEMBER_EPOCH_KINDS`;
    `hostMemberEpochDesk`, `memberEpochSource`, `requestMemberEpoch`,
    `encodeMemberEpochRequest`, `decodeMemberEpochRequest`,
    `encodeMemberEpochGrant`, `decodeMemberEpochGrant`, `readRekeyEvidence`,
    `deriveMemberEpochRequestKey`, `MAX_MEMBER_EPOCH_CHAIN`.
  - `requestRoomEpoch` takes an optional `members` source; without it, it
    behaves exactly as before.
  - `memberEpochSource` watches the room's rekeys and refuses a member
    grant that stops short of the newest authority-signed one, so a member
    removed at epoch E cannot hold a requester at E-1 when the caller
    passes no `expected`.
  - Member grants (20472) are signed by a one-time key per grant, not the
    answering member's device key, so a grant does not publicly tie that
    device to the room. `MemberEpochGrant` has no `from`, and
    `encodeMemberEpochGrant` takes no `deviceSk`.
  - `memberEpochSource`'s `removed` is a function or an iterable read once,
    so a generator is not used up by the first grant.
  - Two new wire labels: `kithmoot/v1/epoch-commit:` and
    `kithmoot/v1/member-epoch-request-key`.
  - `vectors/member-epoch-vectors.json` (KithMoot vector format, shipped in
    the package) and `scripts/generate-member-epoch.mjs`.
- The browser bundle budget for the main entry rises to 64 KB minified /
  19 KB gzip (measured 51.2 / 14.9).

## 0.4.0

### Added

- Room relays: the relays a room is created on, carried in its signed group
  invitation so every member's pool includes them and two members can never
  end up on disjoint relays. `encodePersistentInvitation` takes an optional
  `relays`: one to eight distinct strings, each a safe relay URL
  (`isSafeRelayUrl`) in canonical form (`normalizeURL` from
  `nostr-tools/utils`, e.g. `wss://relay.example.com/`) with no
  credentials, else it throws. The encrypted v3 body carries them after
  `ends` (key order `v, room, secret, ends, relays`; the version stays 3).
  `decodePersistentInvitation` returns `relays` (and
  `PersistentRoomAdmission` gains it) and returns null for the whole
  envelope when the list is malformed - never a trimmed list.
  `requestPersistentRoomAdmission` keeps the relays of the newest signed
  copy (by `created_at`) that names any; a copy naming none says nothing
  about them, and between equal timestamps the first heard stays. Contrast
  `endsAt`, where the earliest end wins.
- `isInvitationRelays`, `requireInvitationRelays` and
  `MAX_INVITATION_RELAYS` (8): the rule, for callers that build the list.

With no `relays`, the body is byte-identical to 0.3.0's, and a 0.3.0
reader ignores the key. `scripts/diff-source.mjs` declares each added line
(see EXTRACTION.md "Room relays").

## 0.3.0

### Added

- Conference rooms: a persistent group that ends on a fixed date.
  `encodePersistentInvitation` takes an optional `endsAt` (unix seconds,
  after `now` and no more than 30 days beyond it, else it throws). With it,
  the encrypted v3 body carries `ends` (the version stays 3) and the kind
  1463 event carries a NIP-40 `['expiration', String(endsAt)]` tag, so
  relays drop the invitation when the room ends. `decodePersistentInvitation`
  returns `endsAt` (and `PersistentRoomAdmission` gains it) when the body
  has a positive whole-number `ends`; it returns null when an `expiration`
  tag is present and does not equal the body's `ends`, when there are two
  `expiration` tags, or when `ends` is malformed. `requestPersistentRoomAdmission`
  keeps the earliest `endsAt` among the signed copies it hears.
- `encodeInvitationRetirement` takes `endsAt`, tagging the kind 1461
  tombstone with the same expiration.
- `encodeRekeyEvent`, `encodeEpochRequest`, `encodeEpochGrant`,
  `hostRoomEpoch` and `requestRoomEpoch` take `expiresAt`, so a conference
  room's epoch events lapse with it.
- `withExpiration(tags, expiresAt)`, `isRoomEnds`, `requireRoomEnds` and
  `MAX_ROOM_ENDS_SECONDS`: the expiration rule every event signed for a
  conference room follows - add the end if the event has no expiration,
  keep an earlier one, lower a later one, never two.

With no `endsAt`/`expiresAt`, every encoder produces exactly the bytes it
did in 0.2.0. `scripts/diff-source.mjs` declares each added line (see
EXTRACTION.md "Conference rooms").

## 0.2.0

### Added

- `deriveScoped(epoch, label)` for app-defined keys under an epoch, and
  `createSubKeyCertificate` / `verifySubKeyCertificate` for never-published
  sub-key certificates (see README and `vectors/fold-vectors.json`).

### Changed (breaking behaviour, pre-1.0)

- **`createDeviceCredential` now throws for a person-scope credential a
  restamping signer would make unverifiable**
  ([forgesworn/kithmoot#205](https://github.com/forgesworn/kithmoot/issues/205)).
  Previously, a remote signer that restamped `created_at` to an earlier
  clock could make `createDeviceCredential` return a credential that every
  `verifyDeviceCredential` call would then refuse as `"longer than 30
  days"` - the mint-time cap was checked against the requested `now`, while
  the verifier checks against the signed `created_at`. `createDeviceCredential`
  now re-checks with the verifier's own measurement and throws a new typed
  error, `RestampedCredentialExpiryError` (exported from the package root),
  instead of returning a credential doomed to fail everywhere.
  - **Who is affected**: only callers passing `scope: 'person'` whose
    `identity.signEvent` may restamp `created_at` (a NIP-46 bunker, a NIP-55
    phone signer, or any other out-of-process signer) AND whose requested
    `expiresAt` is close enough to `now + 30 days` that the restamp pushes
    the real duration over the cap. A local signer (`localIdentity`), or any
    signer that does not restamp, is unaffected. Room-scope credentials
    (`roomId` set, no `scope`) have no 30-day cap and are unaffected.
  - **Migration**: catch `RestampedCredentialExpiryError` and retry with a
    shorter `expiresAt` margin (this kit's own vectors use a one-hour
    margin: `now + PERSON_CREDENTIAL_MAX_SECONDS - 3600`), as the downstream
    sync spec that reported this issue already does.
  - **KithMoot pairing required**: KithMoot has cut over to this kit and
    pins `@forgesworn/fold-kit` exactly, so its `src/credential.ts` is a
    re-export and picks this fix up on its next version bump. That bump must
    land in the same KithMoot PR as the matching change to its
    `vectors/verify-circle.test.ts` `refused-over-30-days` case (M15) and
    `vectors/generate-circle.mjs`, which still expect the mint to return the
    over-cap event rather than throw.
