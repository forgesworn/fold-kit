#!/usr/bin/env node
// Proves every moved module's body is byte-identical to the pinned KithMoot
// source commit this kit was extracted from (see EXTRACTION.md): a script
// that diffs every moved file against the pinned commit, with import lines
// stripped, for zero difference.
//
// Needs a local checkout of the pinned source commit (see EXTRACTION.md for
// the exact commit). Point FOLD_KIT_SOURCE_DIR at that checkout's root:
//
//   FOLD_KIT_SOURCE_DIR=/path/to/kithmoot npm run diff-source
//
// This script only reads from that checkout - it never writes to it.
// KithMoot is public (github.com/forgesworn/kithmoot), so CI checks out the
// pinned commit itself and sets FOLD_KIT_SOURCE_DIR before this runs (see
// .github/workflows/ci.yml). With no FOLD_KIT_SOURCE_DIR set at all - the
// default for a local run that has not fetched that checkout - it prints a
// notice and exits 0 rather than failing, so this remains safe to leave in
// `npm run check` for anyone working in this repo without a KithMoot
// checkout to hand.
import { execFileSync } from 'node:child_process'
import { readFileSync, existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const sourceDir = process.env.FOLD_KIT_SOURCE_DIR
const sourceCommit = process.env.FOLD_KIT_SOURCE_COMMIT ?? '5babfec'

if (!sourceDir) {
  console.log('diff-source: FOLD_KIT_SOURCE_DIR is not set - skipping (see scripts/diff-source.mjs header).')
  process.exit(0)
}
if (!existsSync(sourceDir)) {
  console.error(`diff-source: FOLD_KIT_SOURCE_DIR (${sourceDir}) does not exist`)
  process.exit(1)
}

/** Reads a file at `sourceCommit` from the source checkout, read-only. */
function readAtCommit(relPath) {
  return execFileSync('git', ['show', `${sourceCommit}:${relPath}`], { cwd: sourceDir, encoding: 'utf8' })
}

function readKit(relPath) {
  return readFileSync(join(root, relPath), 'utf8')
}

let failures = 0

/**
 * Whole-file comparison for modules copied with only their import paths
 * changed. `importRewrites` undoes each kit-side import rewrite before
 * diffing, so the comparison is against the pinned source verbatim.
 */
function checkWholeFile(kitPath, sourcePath, importRewrites = []) {
  const kitText = readKit(kitPath)
  const sourceText = readAtCommit(sourcePath)
  let normalised = kitText
  for (const [from, to] of importRewrites) normalised = normalised.split(from).join(to)
  if (normalised !== sourceText) {
    failures += 1
    console.error(`FAIL (whole file): ${kitPath} differs from ${sourcePath}@${sourceCommit} beyond the declared import rewrites`)
    printFirstDiffLine(normalised, sourceText, kitPath)
  } else {
    console.log(`ok   (whole file): ${kitPath} == ${sourcePath}@${sourceCommit}`)
  }
}

/**
 * Exact comparison for a module that was subsetted or had code extracted
 * into a new file (kinds.ts, types.ts, access.ts, channel.ts - see
 * EXTRACTION.md).
 *
 * `chunks` is the ordered, COMPLETE (never truncated) list of verbatim
 * excerpts this file kept from the source, joined with `separator` between
 * them. Two things are checked, together proving the kit's body is made of
 * exactly these excerpts and nothing else:
 *
 *   1. `kitBody` (the kit file's own moved/extracted code - everything
 *      between `bodyStart` and `bodyEnd`, i.e. the kit's added header
 *      comment and, for channel.ts, its own trailing CHANNEL_LABELS export
 *      stripped out) must equal `chunks.join(separator)` EXACTLY. Any body
 *      drift, or any kit-side addition not accounted for by a chunk (such
 *      as a constant nobody remembered to list here), breaks this equality.
 *   2. Each chunk must be found in the pinned source file, in order,
 *      without overlapping the previous match. This is equivalent to
 *      proving the source file, with these matched ranges deleted, is what
 *      was left behind - the parts of the source that did not move.
 *
 * A chunk that is a bare prefix of a declaration (missing its body, as an
 * earlier version of this script had for two access.ts declarations) would
 * pass check 2 trivially and fail check 1 as soon as the kit's real body
 * runs past the prefix - so check 1 alone rules out silently truncated
 * chunks as well as added or drifted content.
 */
function checkExact(kitPath, sourcePath, { bodyStart, bodyEnd, chunks, separator = '\n\n' }) {
  const kitText = readKit(kitPath)
  const sourceText = readAtCommit(sourcePath)

  const startIdx = kitText.indexOf(bodyStart)
  if (startIdx === -1) {
    failures += 1
    console.error(`FAIL (exact): ${kitPath} does not contain its declared bodyStart marker`)
    return
  }
  const bodyFrom = startIdx + bodyStart.length
  const bodyTo = bodyEnd === undefined ? kitText.length : kitText.indexOf(bodyEnd, bodyFrom)
  if (bodyTo === -1) {
    failures += 1
    console.error(`FAIL (exact): ${kitPath} does not contain its declared bodyEnd marker`)
    return
  }
  const kitBody = kitText.slice(bodyFrom, bodyTo).replace(/\n+$/, '')

  const reconstructed = chunks.join(separator)
  let ok = true
  if (kitBody !== reconstructed) {
    ok = false
    failures += 1
    console.error(`FAIL (exact): ${kitPath} body does not equal the declared chunks joined together - added, removed or drifted content`)
    printFirstDiffLine(kitBody, reconstructed, `${kitPath} (kit body vs. reconstructed chunks)`)
  }

  let pos = 0
  for (const [i, chunk] of chunks.entries()) {
    const idx = sourceText.indexOf(chunk, pos)
    if (idx === -1) {
      ok = false
      failures += 1
      console.error(`FAIL (exact): chunk ${i} of ${kitPath} not found verbatim (at or after the previous chunk) in ${sourcePath}@${sourceCommit}: "${chunk.split('\n')[0].slice(0, 60)}..."`)
      continue
    }
    pos = idx + chunk.length
  }

  if (ok) console.log(`ok   (exact, ${chunks.length} chunks): ${kitPath} <-> ${sourcePath}@${sourceCommit}`)
}

function printFirstDiffLine(a, b, label) {
  const aLines = a.split('\n')
  const bLines = b.split('\n')
  for (let i = 0; i < Math.max(aLines.length, bLines.length); i++) {
    if (aLines[i] !== bLines[i]) {
      console.error(`  first differing line ${i + 1} in ${label}:`)
      console.error(`    kit:    ${aLines[i] ?? '<EOF>'}`)
      console.error(`    other:  ${bLines[i] ?? '<EOF>'}`)
      break
    }
  }
}

// --- Whole-file modules (import paths unchanged, or rewritten as noted) ---

for (const f of ['hex.ts', 'verify.ts', 'identity.ts', 'room.ts', 'network-hints.ts', 'display-name.ts', 'lane.ts']) {
  checkWholeFile(`src/${f}`, `src/${f}`)
}

/** Authenticated refusals: exact additions, preserving all earlier profiles. */
const INVITATION_DECLINE_CHANGES = {
  "src/invitation.ts": [
    [
      "import { decodeInvitationDecline, InvitationDeclinedError } from './invitation-decline.js'\n",
      "",
      1
    ],
    [
      "        const declined = decodeInvitationDecline(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })\n        if (declined) { finish(() => reject(new InvitationDeclinedError())); return }\n",
      "",
      1
    ]
  ]
}

/** Account proof and request lifecycle: undo only the exact declared hunks. */
const INVITATION_ACCOUNT_CHANGES = {
  "src/invitation.ts": [
    [
      "import { verifyEventUncached } from './verify.js'\nimport { withExpiration } from './expiration.js'\nimport { deriveRoom } from './room.js'\nimport type { ParticipantIdentity } from './identity.js'\n\nconst INVITATION_ID_INFO = 'kithmoot/v2/invitation-id'\nconst INVITATION_REQUEST_KEY_INFO = 'kithmoot/v2/invitation-request-key'\nconst INVITATION_ACCOUNT_PROOF = 'kithmoot/v2/invitation-account-proof'\nconst INVITATION_MAX_AGE_SECONDS = 90\nconst DEFAULT_TIMEOUT_MS = 60_000\nconst DEFAULT_RETRY_MS = 2_000\n",
      "import { verifyEventUncached } from './verify.js'\nimport { withExpiration } from './expiration.js'\nimport { deriveRoom } from './room.js'\n\nconst INVITATION_ID_INFO = 'kithmoot/v2/invitation-id'\nconst INVITATION_REQUEST_KEY_INFO = 'kithmoot/v2/invitation-request-key'\nconst INVITATION_MAX_AGE_SECONDS = 90\nconst DEFAULT_TIMEOUT_MS = 60_000\nconst DEFAULT_RETRY_MS = 2_000\n",
      1
    ],
    [
      "   *  before letting people in has a name to decide on. Optional, and a\n   *  claim like any name: the host's card says who *says* they are. */\n  name?: string\n  /** A claimed account or room identity. This does not establish control\n   *  of that account; only a matching accountProof can do that. */\n  participant?: string\n  accountProof?: Event\n}\n\n/** How much of a name an admission request carries. The same bound as a\n",
      "   *  before letting people in has a name to decide on. Optional, and a\n   *  claim like any name: the host's card says who *says* they are. */\n  name?: string\n  /** Their participant key, when they hold one: a Nostr account, or a\n   *  room identity already made. A host can then recognise a member\n   *  coming back, or a key the room already knows. */\n  participant?: string\n}\n\n/** How much of a name an admission request carries. The same bound as a\n",
      1
    ],
    [
      "  now: number\n  name?: string\n  participant?: string\n  /** Account-signed proof bound to this invitation, request device and time.\n   *  The proof stays inside the bearer-encrypted request, never a public relay\n   *  event. Without it, `participant` remains an unverified claim. */\n  accountProof?: Event\n}\n\nexport interface EncodeInvitationAccountProofOptions {\n  invitation: RoomInvitation\n  device: string\n  identity: ParticipantIdentity\n  now: number\n}\n\n/** Prove control of an account for one ephemeral admission device. This is\n * deliberately separate from a room device credential: a guest does not yet\n * know the room or its traffic key, and this proof grants neither. */\nexport async function encodeInvitationAccountProof(opts: EncodeInvitationAccountProofOptions): Promise<Event> {\n  if (!Number.isSafeInteger(opts.now) || opts.now < 0) throw new Error('invalid invitation account proof time')\n  const device = requirePubkey(opts.device), participant = requirePubkey(opts.identity.pubkey)\n  const proof = await opts.identity.signEvent({\n    kind: KINDS.INVITATION_REQUEST,\n    created_at: opts.now,\n    tags: [['t', INVITATION_ACCOUNT_PROOF], ['d', deriveInvitationId(opts.invitation)], ['p', requirePubkey(opts.invitation.inviter)]],\n    content: JSON.stringify({ v: 1, device }),\n  })\n  if (!accountProofMatches(proof, { invitation: opts.invitation, device, participant, now: opts.now })) throw new Error('invalid invitation account proof from signer')\n  return proof\n}\n\nfunction accountProofMatches(raw: unknown, opts: { invitation: RoomInvitation; device: string; participant?: string; now: number }): boolean {\n  try {\n    if (!raw || typeof raw !== 'object' || !opts.participant) return false\n    const proof = raw as Event\n    if (proof.kind !== KINDS.INVITATION_REQUEST || proof.created_at !== opts.now || !hexEquals(proof.pubkey, opts.participant)) return false\n    if (JSON.stringify(proof.tags) !== JSON.stringify([['t', INVITATION_ACCOUNT_PROOF], ['d', deriveInvitationId(opts.invitation)], ['p', requirePubkey(opts.invitation.inviter)]])) return false\n    if (proof.content !== JSON.stringify({ v: 1, device: requirePubkey(opts.device) })) return false\n    return verifyEventUncached(proof)\n  } catch { return false }\n}\n\n/** Who is asking, as decoded from a request. */\n",
      "  now: number\n  name?: string\n  participant?: string\n}\n\n/** Who is asking, as decoded from a request. */\n",
      1
    ],
    [
      "  request: string\n  name?: string\n  participant?: string\n  /** Present only after fresh signature verification of an account proof\n   *  bound to this exact invitation, request-signing device and timestamp.\n   *  Never authorise automatic admission from `participant` alone. */\n  verifiedParticipant?: string\n}\n\n/** Prove possession of the bearer without putting it, or a traffic key, on a relay. */\n",
      "  request: string\n  name?: string\n  participant?: string\n}\n\n/** Prove possession of the bearer without putting it, or a traffic key, on a relay. */\n",
      1
    ],
    [
      "  const name = opts.name?.trim().slice(0, MAX_REQUEST_NAME_LENGTH)\n  if (name) body.name = name\n  if (opts.participant !== undefined) body.participant = requirePubkey(opts.participant)\n  if (opts.accountProof !== undefined) {\n    if (!accountProofMatches(opts.accountProof, { invitation: opts.invitation, device, participant: body.participant, now: opts.now })) throw new Error('invalid invitation account proof')\n    body.accountProof = opts.accountProof\n  }\n  return finalizeEvent(\n    {\n      kind: KINDS.INVITATION_REQUEST,\n",
      "  const name = opts.name?.trim().slice(0, MAX_REQUEST_NAME_LENGTH)\n  if (name) body.name = name\n  if (opts.participant !== undefined) body.participant = requirePubkey(opts.participant)\n  return finalizeEvent(\n    {\n      kind: KINDS.INVITATION_REQUEST,\n",
      1
    ],
    [
      "      if (name) decoded.name = name\n    }\n    if (typeof body.participant === 'string' && /^[0-9a-f]{64}$/i.test(body.participant)) decoded.participant = body.participant.toLowerCase()\n    if (accountProofMatches(body.accountProof, { invitation: opts.invitation, device: decoded.device, participant: decoded.participant, now: event.created_at })) decoded.verifiedParticipant = decoded.participant\n    return decoded\n  } catch {\n    return null\n",
      "      if (name) decoded.name = name\n    }\n    if (typeof body.participant === 'string' && /^[0-9a-f]{64}$/i.test(body.participant)) decoded.participant = body.participant.toLowerCase()\n    return decoded\n  } catch {\n    return null\n",
      1
    ],
    [
      "  onAdmitted?: (device: string) => void\n  /** The same publication acknowledgement, correlated to the request. */\n  onGrantPublished?: (request: InvitationRequest) => void\n  /** Publication failed, or approval came after the request expired.\n   * No admission callback is made. */\n  onGrantFailed?: (request: InvitationRequest, error: unknown) => void\n  /** Called when the creator's durable retirement tombstone is heard. */\n  onRetired?: () => void\n",
      "  onAdmitted?: (device: string) => void\n  /** The same publication acknowledgement, correlated to the request. */\n  onGrantPublished?: (request: InvitationRequest) => void\n  /** Publication rejected or threw. No admission callback is made. */\n  onGrantFailed?: (request: InvitationRequest, error: unknown) => void\n  /** Called when the creator's durable retirement tombstone is heard. */\n  onRetired?: () => void\n",
      1
    ],
    [
      "      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      const grantNow = (): void => {\n        if (closed) return\n        if (!decodeInvitationRequest(event, { invitation: opts.invitation, now: now() })) {\n          try { opts.onGrantFailed?.(request, new Error('the invitation request expired before admission')) } catch { /* Observer only. */ }\n          return\n        }\n        let grant: Event\n        try {\n          grant = encodeInvitationGrant({\n",
      "      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      const grantNow = (): void => {\n        if (closed) return\n        let grant: Event\n        try {\n          grant = encodeInvitationGrant({\n",
      1
    ],
    [
      "  /** Carried in the request for a host who asks before letting people in. */\n  name?: string\n  participant?: string\n  /** Optional proof of the claimed account, made by this matching identity.\n   *  A signer error is a failed request, never a switch to another account. */\n  identity?: ParticipantIdentity\n  signal?: AbortSignal\n}\n\n/** Resolve the room and a bounded responder delegation. Anonymous requests\n * need no account. Supplying an identity signs a proof for this request; its\n * signer may ask the person to approve. Retaining the delegation removes the\n * creator as an availability dependency for the next arrival. */\nexport function requestRoomAdmissionCapability(opts: RequestRoomAdmissionOptions): Promise<RoomAdmission> {\n  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))\n  return new Promise<RoomAdmission>((resolve, reject) => {\n    let settled = false\n    let ownedKey: Uint8Array | undefined\n    let request: Event | undefined\n    let retry: ReturnType<typeof setInterval> | undefined\n    let expiry: ReturnType<typeof setTimeout> | undefined\n    let unsub = () => {}\n\n    function finish(settle: () => void): void {\n      if (settled) return\n      settled = true\n      if (retry !== undefined) clearInterval(retry)\n      if (expiry !== undefined) clearTimeout(expiry)\n      opts.signal?.removeEventListener('abort', abort)\n      try { unsub() } catch { /* A broken observer cannot keep the request live. */ }\n      ownedKey?.fill(0)\n      settle()\n    }\n    function abort(): void {\n      const error = new Error('invitation request cancelled')\n      error.name = 'AbortError'\n      finish(() => reject(error))\n    }\n    function ask(): void {\n      if (!settled && request) {\n        // Keep the same signed request on retries; a late publish result\n        // never revives a cancelled or expired exchange.\n        try { void opts.transport.publish(request).catch(() => {}) } catch { /* Retried within the same deadline. */ }\n      }\n    }\n\n    try {\n      if (opts.signal?.aborted) { abort(); return }\n      const requestedTimeout = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, retryMs = opts.retryMs ?? DEFAULT_RETRY_MS\n      if (!Number.isFinite(requestedTimeout) || requestedTimeout <= 0 || !Number.isFinite(retryMs) || retryMs <= 0) throw new Error('invalid invitation request timing')\n      const participant = opts.participant === undefined\n        ? (opts.identity ? requirePubkey(opts.identity.pubkey) : undefined)\n        : requirePubkey(opts.participant)\n      if (opts.identity && (!participant || !hexEquals(requirePubkey(opts.identity.pubkey), participant))) throw new Error('invitation account does not match the requested participant')\n      // Clone caller-owned keys before asynchronous signing, and erase only\n      // our copy on every outcome. The caller retains ownership of its key.\n      if (opts.requesterSk) require32(opts.requesterSk, 'requester secret key')\n      ownedKey = opts.requesterSk?.slice() ?? generateSecretKey()\n      const requester = getPublicKey(ownedKey), invitationId = deriveInvitationId(opts.invitation), requestedAt = now()\n      if (!Number.isSafeInteger(requestedAt) || requestedAt < 0) throw new Error('invalid invitation request time')\n      // Signing and relay waiting share one deadline, no longer than the\n      // request's authenticated freshness window. Approval does not renew it.\n      expiry = setTimeout(() => finish(() => reject(new Error(opts.identity && !request\n        ? 'the account did not finish signing the invitation request'\n        : 'the room is not answering this invitation'))), Math.min(requestedTimeout, INVITATION_MAX_AGE_SECONDS * 1000))\n      opts.signal?.addEventListener('abort', abort, { once: true })\n      if (opts.signal?.aborted) { abort(); return }\n      unsub = opts.transport.subscribe([\n        { kinds: [KINDS.INVITATION_GRANT], '#d': [invitationId], '#p': [requester] },\n        { kinds: [KINDS.INVITATION_RETIREMENT], '#d': [invitationId], authors: [opts.invitation.inviter] },\n      ], event => {\n        if (settled) return\n        const retired = decodeInvitationRetirementNotice(event, opts.invitation)\n        if (retired) { finish(() => reject(retirementError(retired))); return }\n        if (!request) return\n        const admission = decodeRoomAdmissionGrant(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })\n        if (admission) {\n          // The delegation owns its responder key after admission. Erasing\n          // our exchange key must not erase that independently retained key.\n          const retained = { ...admission, delegate: { ...admission.delegate, delegateSk: admission.delegate.delegateSk.slice() } }\n          finish(() => resolve(retained))\n        }\n      })\n      if (settled) { unsub(); return }\n      const prepare = async (): Promise<void> => {\n        const accountProof = opts.identity ? await encodeInvitationAccountProof({ invitation: opts.invitation, device: requester, identity: opts.identity, now: requestedAt }) : undefined\n        if (settled) return\n        const at = now()\n        if (!Number.isSafeInteger(at) || Math.abs(at - requestedAt) > INVITATION_MAX_AGE_SECONDS) throw new Error('the invitation request expired while signing')\n        request = encodeInvitationRequest({ invitation: opts.invitation, requesterSk: ownedKey!, now: requestedAt,\n          ...(opts.name !== undefined ? { name: opts.name } : {}), ...(participant !== undefined ? { participant } : {}),\n          ...(accountProof ? { accountProof } : {}) })\n        retry = setInterval(ask, retryMs)\n        ask()\n      }\n      void prepare().catch(error => finish(() => reject(error)))\n    } catch (error) { finish(() => reject(error)) }\n  })\n}\n\n",
      "  /** Carried in the request for a host who asks before letting people in. */\n  name?: string\n  participant?: string\n}\n\n/** Resolve the room and a bounded responder delegation, with no account or\n * prompt. Retaining the delegation is what removes the creator as an\n * availability dependency for the next arrival. */\nexport function requestRoomAdmissionCapability(opts: RequestRoomAdmissionOptions): Promise<RoomAdmission> {\n  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))\n  const requesterSk = opts.requesterSk ?? generateSecretKey()\n  const requester = getPublicKey(requesterSk)\n  const request = encodeInvitationRequest({\n    invitation: opts.invitation, requesterSk, now: now(),\n    ...(opts.name !== undefined ? { name: opts.name } : {}),\n    ...(opts.participant !== undefined ? { participant: opts.participant } : {}),\n  })\n\n  return new Promise<RoomAdmission>((resolve, reject) => {\n    let settled = false\n    let retry: ReturnType<typeof setInterval> | undefined\n    let expiry: ReturnType<typeof setTimeout> | undefined\n    const invitationId = deriveInvitationId(opts.invitation)\n\n    let unsub = () => {}\n    unsub = opts.transport.subscribe(\n      [\n        { kinds: [KINDS.INVITATION_GRANT], '#d': [invitationId], '#p': [requester] },\n        { kinds: [KINDS.INVITATION_RETIREMENT], '#d': [invitationId], authors: [opts.invitation.inviter] },\n      ],\n      (event) => {\n        const retired = decodeInvitationRetirementNotice(event, opts.invitation)\n        if (retired) {\n          finish(() => reject(retirementError(retired)))\n          return\n        }\n        const admission = decodeRoomAdmissionGrant(event, {\n          invitation: opts.invitation,\n          requesterSk,\n          request: request.id,\n          now: now(),\n        })\n        if (admission) finish(() => resolve(admission))\n      },\n    )\n    if (settled) unsub()\n\n    function finish(settle: () => void): void {\n      if (settled) return\n      settled = true\n      if (retry !== undefined) clearInterval(retry)\n      if (expiry !== undefined) clearTimeout(expiry)\n      unsub()\n      settle()\n    }\n\n    function ask(): void {\n      if (!settled) opts.transport.publish(request).catch(() => {})\n    }\n\n    expiry = setTimeout(\n      () => finish(() => reject(new Error('the room is not answering this invitation'))),\n      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,\n    )\n    retry = setInterval(ask, opts.retryMs ?? DEFAULT_RETRY_MS)\n    ask()\n  })\n}\n\n",
      1
    ],
    [
      " *  list rather than scanning file text for matching comments. Pure data -\n *  adding this export changes no runtime behaviour. */\nexport const INVITATION_LABELS = [\n  \"kithmoot/v2/invitation-account-proof\",\n  \"kithmoot/v2/invitation-delegation:\",\n  \"kithmoot/v2/invitation-id\",\n  \"kithmoot/v2/invitation-request-key\",\n",
      " *  list rather than scanning file text for matching comments. Pure data -\n *  adding this export changes no runtime behaviour. */\nexport const INVITATION_LABELS = [\n  \"kithmoot/v2/invitation-delegation:\",\n  \"kithmoot/v2/invitation-id\",\n  \"kithmoot/v2/invitation-request-key\",\n",
      1
    ]
  ]
}

/** Grant publication acknowledgement: transport settlement changes local
 * callbacks only. Request/grant encoders and envelope versions are unchanged.
 * Undo the two exact declared hunks before checking the extracted source. */
const GRANT_PUBLICATION_CHANGES = {
  "src/invitation.ts": [
    [
      "  now?: () => number\n  /** Called after the injected transport acknowledges publication. This is\n   * not proof that the guest received the grant or joined the room. */\n  onAdmitted?: (device: string) => void\n  /** The same publication acknowledgement, correlated to the request. */\n  onGrantPublished?: (request: InvitationRequest) => void\n  /** Publication rejected or threw. No admission callback is made. */\n  onGrantFailed?: (request: InvitationRequest, error: unknown) => void\n  /** Called when the creator's durable retirement tombstone is heard. */\n",
      "  now?: () => number\n  onAdmitted?: (device: string) => void\n  /** Called when the creator's durable retirement tombstone is heard. */\n",
      1
    ],
    [
      "        }\n        // The decision to approve and the publication of its grant are\n        // separate states. A rejected send must never look like admission.\n        Promise.resolve()\n          .then(() => { if (!closed) return opts.transport.publish(grant) })\n          .then(() => {\n            if (closed) return\n            // One observer throwing must not change the publish outcome or\n            // prevent an independent observer from hearing it.\n            try { opts.onGrantPublished?.(request) } catch { /* Observer only. */ }\n            try { opts.onAdmitted?.(request.device) } catch { /* Observer only. */ }\n          }, error => {\n            if (!closed) opts.onGrantFailed?.(request, error)\n          })\n          .catch(() => { /* A failure observer cannot escape the relay loop. */ })\n      }\n",
      "        }\n        opts.transport.publish(grant).catch(() => {})\n        opts.onAdmitted?.(request.device)\n      }\n",
      1
    ]
  ]
}

/**
 * Self-destructing rooms (0.9.0, see docs/room-destruct.md): an optional
 * `destruct: true` in the group invitation body, beside `ends`, in an ended
 * room's retirement, and in a closing rekey's body, each surfaced on its
 * reader. With the flag absent every event is byte-identical to 0.8.0's.
 * Declared as 0.9.0 text -> 0.8.0 text, generated hunk by hunk from the
 * diff with one line of context, and applied before every other change set.
 */
const DESTRUCT_CHANGES = {
  "src/invitation.ts": [
    ["  ended?: boolean\n  /** The ended room self-destructs: every device deletes what it wrote and\n   * forgets the room. Only beside `ended`, else it throws. Unlike the\n   * invitation's own flag this content is not encrypted: it says no more\n   * than `ended` does about a link nobody outside the room can name.\n   * Omitted or false, the event is byte-identical to 0.8.0's. */\n  destruct?: boolean\n  /** A conference room's end, in unix seconds: the tombstone carries the", "  ended?: boolean\n  /** A conference room's end, in unix seconds: the tombstone carries the", 1],
    ["  }\n  if (opts.destruct && !opts.ended) throw new Error('only an ended room can self-destruct')\n  return finalizeEvent(", "  }\n  return finalizeEvent(", 1],
    ["      tags: withExpiration([['d', deriveInvitationId(opts.invitation)]], opts.endsAt),\n      content: JSON.stringify(opts.ended ? (opts.destruct ? { v: 1, ended: true, destruct: true } : { v: 1, ended: true }) : { v: 1 }),\n    },", "      tags: withExpiration([['d', deriveInvitationId(opts.invitation)]], opts.endsAt),\n      content: JSON.stringify(opts.ended ? { v: 1, ended: true } : { v: 1 }),\n    },", 1],
    ["\n/** A valid retirement, whether it says the room was ended, and whether the\n * ended room self-destructs (`destruct`, believed only beside `ended`).\n * Undefined for anything that is not a valid retirement of this invitation. */\nexport function decodeInvitationRetirementNotice(event: Event, invitation: RoomInvitation): { ended: boolean; destruct?: true } | undefined {\n  try {", "\n/** A valid retirement, and whether it says the room was ended. Undefined\n * for anything that is not a valid retirement of this invitation. */\nexport function decodeInvitationRetirementNotice(event: Event, invitation: RoomInvitation): { ended: boolean } | undefined {\n  try {", 1],
    ["    if (event.tags.find((tag) => tag[0] === 'd')?.[1] !== deriveInvitationId(invitation)) return undefined\n    const body = JSON.parse(event.content) as { v?: unknown; ended?: unknown; destruct?: unknown }\n    if (body.v !== 1) return undefined\n    return body.ended === true && body.destruct === true ? { ended: true, destruct: true } : { ended: body.ended === true }\n  } catch {", "    if (event.tags.find((tag) => tag[0] === 'd')?.[1] !== deriveInvitationId(invitation)) return undefined\n    const body = JSON.parse(event.content) as { v?: unknown; ended?: unknown }\n    return body.v === 1 ? { ended: body.ended === true } : undefined\n  } catch {", 1],
  ],
  "src/persistent-invitation.ts": [
    ["  relays?: string[]\n  /** The room self-destructs: when it ends, every device deletes what it\n   *  wrote and forgets the room. Absent for a room that simply ends. */\n  destruct?: true\n}", "  relays?: string[]\n}", 1],
    ["  relays?: readonly string[]\n  /** The room self-destructs when it ends, by its time or by its authority\n   *  closing it. Written inside the encrypted body only, never as a tag.\n   *  Omitted or false, the event is byte-identical to 0.8.0's. */\n  destruct?: boolean\n}): Event {", "  relays?: readonly string[]\n}): Event {", 1],
    ["    content: nip44.v2.encrypt(JSON.stringify({\n      v: 3, room, secret: base64urlnopad.encode(opts.roomSecret), ...(ends === undefined ? {} : { ends }), ...(opts.destruct ? { destruct: true } : {}), ...(relays === undefined ? {} : { relays }),\n    }), welcomeKey(opts.invitation)),", "    content: nip44.v2.encrypt(JSON.stringify({\n      v: 3, room, secret: base64urlnopad.encode(opts.roomSecret), ...(ends === undefined ? {} : { ends }), ...(relays === undefined ? {} : { relays }),\n    }), welcomeKey(opts.invitation)),", 1],
    ["    if (body.relays !== undefined && !isInvitationRelays(body.relays)) return null\n    // Self-destruct is `true` or absent; anything else is a malformed\n    // envelope, refused as a malformed end is.\n    if (body.destruct !== undefined && body.destruct !== true) return null\n    const admission: PersistentRoomAdmission = ends === undefined ? { secret, persistent: true, epoch: 0 } : { secret, persistent: true, epoch: 0, endsAt: ends }\n    if (body.relays !== undefined) admission.relays = [...body.relays]\n    if (body.destruct === true) admission.destruct = true\n    return admission", "    if (body.relays !== undefined && !isInvitationRelays(body.relays)) return null\n    const admission: PersistentRoomAdmission = ends === undefined ? { secret, persistent: true, epoch: 0 } : { secret, persistent: true, epoch: 0, endsAt: ends }\n    if (body.relays !== undefined) admission.relays = [...body.relays]\n    return admission", 1],
    ["        if (admission?.endsAt !== undefined && (decoded.endsAt === undefined || decoded.endsAt > admission.endsAt)) decoded.endsAt = admission.endsAt\n        // Two signed copies that disagree on self-destruct: it sticks, for\n        // the same reason, so a stale copy can never keep a room's content.\n        if (admission?.destruct) decoded.destruct = true\n        // Two signed copies that disagree on the room's relays: the newest", "        if (admission?.endsAt !== undefined && (decoded.endsAt === undefined || decoded.endsAt > admission.endsAt)) decoded.endsAt = admission.endsAt\n        // Two signed copies that disagree on the room's relays: the newest", 1],
  ],
  "src/epoch.ts": [
    ["  closed?: true\n  /** The closed room self-destructs. Written only beside `closed`, and not\n   *  believed without it. */\n  destruct?: true\n  /** A turn of the key on the room's schedule: nobody was removed and the", "  closed?: true\n  /** A turn of the key on the room's schedule: nobody was removed and the", 1],
    ["  closed?: boolean\n  /** The room being closed self-destructs: every device deletes what it\n   *  wrote and forgets the room. Inside the encrypted body. Refused\n   *  without `closed`. Omitted, the event is byte-identical to before. */\n  destruct?: boolean\n  /** Mark this as a scheduled turn of the key rather than a removal, so", "  closed?: boolean\n  /** Mark this as a scheduled turn of the key rather than a removal, so", 1],
    ["  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')\n  if (opts.destruct && !opts.closed) throw new Error('only a closing rekey can self-destruct the room')\n  const keys: Record<string, string> = {}", "  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')\n  const keys: Record<string, string> = {}", 1],
    ["    ...(opts.closed ? { closed: true } : {}),\n    ...(opts.destruct ? { destruct: true } : {}),\n    ...(opts.scheduled ? { scheduled: true } : {}),", "    ...(opts.closed ? { closed: true } : {}),\n    ...(opts.scheduled ? { scheduled: true } : {}),", 1],
    ["  closed: boolean\n  /** True when the closed room self-destructs. Absent unless `closed`:\n   *  beside an open room the flag is not believed, and the rekey is read\n   *  as if it were not there. */\n  destruct?: true\n  /** True for a scheduled turn of the key: nobody removed, the room still", "  closed: boolean\n  /** True for a scheduled turn of the key: nobody removed, the room still", 1],
    ["    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    if (body.destruct === true && notice.closed) notice.destruct = true\n    if (body.scheduled === true && notice.removed.length === 0 && !notice.closed) notice.scheduled = true", "    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    if (body.scheduled === true && notice.removed.length === 0 && !notice.closed) notice.scheduled = true", 1],
  ],
}

/**
 * Scheduled rekeys (0.8.0, see docs/scheduled-rekey.md): a `scheduled`
 * marker in the rekey body, the history window (`HISTORY_WINDOW_SECONDS`,
 * `MAX_HISTORY_EPOCHS`, `epochsInWindow`), and the window's left epochs in
 * the authority's grant (`passed`, `HostRoomEpochOptions.past`). A rekey
 * without the marker, and a grant without `passed`, is byte-identical to
 * 0.7.0's. Declared as 0.8.0 text -> 0.7.0 text, generated hunk by hunk from
 * the diff with one line of context, and applied after `DESTRUCT_CHANGES`
 * and before `SEAL_CHANGES`.
 */
const SCHEDULE_CHANGES = {
  "src/epoch.ts": [
    ["  closed?: true\n  /** A turn of the key on the room's schedule: nobody was removed and the\n   *  room stays open, so a client need not announce it. Never written\n   *  beside a removal or a close, and not believed beside one. */\n  scheduled?: true\n  /** `epochCommitment(roomId, epoch, secret)`: lets a member hand this epoch", "  closed?: true\n  /** `epochCommitment(roomId, epoch, secret)`: lets a member hand this epoch", 1],
    ["  closed?: boolean\n  /** Mark this as a scheduled turn of the key rather than a removal, so\n   *  clients can let it pass quietly. Refused with a removal or a close: a\n   *  rekey that removes somebody is never quiet. Omitted, the event is\n   *  byte-identical to before. */\n  scheduled?: boolean\n  /** Write the epoch commitment into the body, so any current member can", "  closed?: boolean\n  /** Write the epoch commitment into the body, so any current member can", 1],
    ["  const removed = [...new Set(opts.removed.map((p) => requireHex32(p, 'removed participant')))].sort()\n  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')\n  const keys: Record<string, string> = {}", "  const removed = [...new Set(opts.removed.map((p) => requireHex32(p, 'removed participant')))].sort()\n  const keys: Record<string, string> = {}", 1],
    ["    ...(opts.closed ? { closed: true } : {}),\n    ...(opts.scheduled ? { scheduled: true } : {}),\n    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),", "    ...(opts.closed ? { closed: true } : {}),\n    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),", 1],
    ["  closed: boolean\n  /** True for a scheduled turn of the key: nobody removed, the room still\n   *  open. What lets a client move on without saying so. Absent when the\n   *  body contradicts itself, so a removal is always announced. */\n  scheduled?: true\n  /** The new secret, when a copy was sealed for this device. Absent for a", "  closed: boolean\n  /** The new secret, when a copy was sealed for this device. Absent for a", 1],
    ["    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    if (body.scheduled === true && notice.removed.length === 0 && !notice.closed) notice.scheduled = true\n    const members = readMemberList(body.members)", "    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    const members = readMemberList(body.members)", 1],
    ["\n// ---------------------------------------------------------------------------\n// The history window\n// ---------------------------------------------------------------------------\n\n/** How long a member goes on reading an epoch the room has left: 30 days,\n *  as long as a chat log keeps a message. */\nexport const HISTORY_WINDOW_SECONDS = 30 * 86_400\n/** The most left epochs a member goes on reading, and an authority's grant\n *  hands over, however many fall inside the window. A weekly schedule puts\n *  about five in it; removals are what push it higher. Not\n *  `MAX_MEMBER_EPOCH_CHAIN`, which bounds how far behind a member desk will\n *  bring somebody. */\nexport const MAX_HISTORY_EPOCHS = 16\n\n/** An epoch the room has moved past, and when. */\nexport interface LeftEpoch extends RoomEpoch {\n  /** When the room left it, in unix seconds: the `created_at` of the rekey\n   *  out of it. */\n  leftAt: number\n}\n\n/**\n * The left epochs still read at `now`: those left within\n * `HISTORY_WINDOW_SECONDS` (one left exactly that long ago is kept), newest\n * first, one per epoch number (the first given), at most\n * `MAX_HISTORY_EPOCHS`. Every client applies the same rule, so what an\n * authority hands over is what a member goes on reading. Pure, and never\n * throws: an entry with no usable number or time is dropped.\n */\nexport function epochsInWindow<T extends { epoch: number; leftAt: number }>(left: readonly T[], now: number): T[] {\n  const since = now - HISTORY_WINDOW_SECONDS\n  const usable = left.filter(\n    (e) => typeof e === 'object' && e !== null && Number.isSafeInteger(e.epoch) && e.epoch >= 0 && Number.isFinite(e.leftAt) && e.leftAt >= since,\n  )\n  const seen = new Set<number>()\n  const out: T[] = []\n  for (const e of usable.sort((a, b) => b.epoch - a.epoch)) {\n    if (seen.has(e.epoch)) continue\n    seen.add(e.epoch)\n    out.push(e)\n    if (out.length === MAX_HISTORY_EPOCHS) break\n  }\n  return out\n}\n\n// ---------------------------------------------------------------------------", "\n// ---------------------------------------------------------------------------", 1],
    ["\n/** A left epoch as a grant carries it. */\ninterface PassedEpochBody {\n  epoch: number\n  /** base64url, like the grant's own secret. */\n  secret: string\n  /** `LeftEpoch.leftAt`. */\n  left: number\n}\n\ninterface EpochGrantBody {", "\ninterface EpochGrantBody {", 1],
    ["  members?: string[]\n  /** The window's left epochs, oldest first. Absent when there are none. */\n  passed?: PassedEpochBody[]\n  refused?: EpochRefusal", "  members?: string[]\n  refused?: EpochRefusal", 1],
    ["  members?: string[]\n  /**\n   * The epochs the room has left that are still read (`epochsInWindow`),\n   * so a newcomer, or a device back after missing several rekeys, reads\n   * the last month and not only the current epoch. Each is after epoch 0,\n   * whose secret is the room secret and is never handed over, and before\n   * `epoch`; at most `MAX_HISTORY_EPOCHS`, each once. Omitted or empty,\n   * the body is as before.\n   */\n  passed?: readonly LeftEpoch[]\n  refused?: EpochRefusal", "  members?: string[]\n  refused?: EpochRefusal", 1],
    ["\nfunction passedListOf(passed: readonly LeftEpoch[], granted: number): PassedEpochBody[] {\n  if (passed.length > MAX_HISTORY_EPOCHS) throw new Error(`a grant carries at most ${MAX_HISTORY_EPOCHS} passed epochs`)\n  const out = passed\n    .map((e) => {\n      const epoch = requireEpochNumber(e.epoch)\n      if (epoch < 1 || epoch >= granted) throw new Error('a passed epoch comes after epoch 0 and before the one granted')\n      require32(e.secret, 'epoch secret')\n      if (!Number.isSafeInteger(e.leftAt) || e.leftAt < 0) throw new Error('leftAt must be a non-negative integer')\n      return { epoch, secret: base64urlnopad.encode(e.secret), left: e.leftAt }\n    })\n    .sort((a, b) => a.epoch - b.epoch)\n  for (let i = 1; i < out.length; i += 1) {\n    if (out[i]!.epoch === out[i - 1]!.epoch) throw new Error('a passed epoch is listed once')\n  }\n  return out\n}\n\n/** A grant's passed epochs, or undefined unless every entry is in the form\n *  `encodeEpochGrant` writes. One bad entry costs the history, not the\n *  grant: the current epoch still stands. */\nfunction readPassedList(raw: unknown, granted: number): Array<RoomEpoch & { leftAt: number }> | undefined {\n  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_HISTORY_EPOCHS) return undefined\n  const out: Array<RoomEpoch & { leftAt: number }> = []\n  for (const entry of raw) {\n    if (typeof entry !== 'object' || entry === null) return undefined\n    const { epoch, secret, left } = entry as Partial<PassedEpochBody>\n    if (!Number.isSafeInteger(epoch) || (epoch as number) < 1 || (epoch as number) >= granted) return undefined\n    if (out.length > 0 && (epoch as number) <= out[out.length - 1]!.epoch) return undefined\n    if (typeof secret !== 'string' || !Number.isSafeInteger(left) || (left as number) < 0) return undefined\n    let bytes: Uint8Array\n    try {\n      bytes = base64urlnopad.decode(secret)\n    } catch {\n      return undefined\n    }\n    if (bytes.length !== 32) return undefined\n    out.push({ epoch: epoch as number, secret: bytes, leftAt: left as number })\n  }\n  return out\n}\n\n/** Answer one request: the current epoch sealed to the asking device, or a", "\n/** Answer one request: the current epoch sealed to the asking device, or a", 1],
    ["    if (opts.members !== undefined) body.members = memberListOf(opts.members, body.removed)\n    if (opts.passed !== undefined && opts.passed.length > 0) body.passed = passedListOf(opts.passed, body.epoch)\n  }", "    if (opts.members !== undefined) body.members = memberListOf(opts.members, body.removed)\n  }", 1],
    ["      removed: string[]\n      /** Earlier epochs handed over with `epoch`, oldest first. A member's\n       *  answer through `requestRoomEpoch({ members })` carries the epochs\n       *  between the requester's and `epoch` (see `MemberEpochGrant.passed`);\n       *  the authority's carries the window's (`EncodeEpochGrantOptions.passed`),\n       *  when its desk was given them. `leftAt` is when the room left each,\n       *  when the answer said. */\n      passed?: Array<RoomEpoch & { leftAt?: number }>\n      /** The participants the room knows, when the answer carried them. */", "      removed: string[]\n      /** Present on a member's answer through `requestRoomEpoch({ members })`:\n       *  the epochs it carried between the requester's and `epoch`. See\n       *  `MemberEpochGrant.passed`. The authority's own answer has none. */\n      passed?: RoomEpoch[]\n      /** The participants the room knows, when the answer carried them. */", 1],
    ["    if (secret.length !== 32) return null\n    const passed = readPassedList(body.passed, body.epoch as number)\n    return { epoch: { epoch: body.epoch as number, secret }, removed, ...listed, ...(passed ? { passed } : {}) }\n  } catch {", "    if (secret.length !== 32) return null\n    return { epoch: { epoch: body.epoch as number, secret }, removed, ...listed }\n  } catch {", 1],
    ["  members?: () => readonly string[]\n  /**\n   * The epochs the room has left, with their secrets and when it left\n   * each: every grant carries those still in the window, so a newcomer\n   * reads the last month as a returning member does. Asked on every grant.\n   * Whatever a grant could not carry (epoch 0, an epoch not before the\n   * current one, a bad secret) is left out rather than costing the grant.\n   */\n  past?: () => readonly LeftEpoch[]\n  /**", "  members?: () => readonly string[]\n  /**", 1],
    ["\n/** What a desk hands over of `past()`: the window's epochs below the one it\n *  grants, leaving out anything `encodeEpochGrant` would refuse, so a bad\n *  entry costs the history and never the grant. */\nfunction passedFor(past: (() => readonly LeftEpoch[]) | undefined, granted: number, now: number): LeftEpoch[] {\n  if (!past) return []\n  let given: readonly LeftEpoch[]\n  try {\n    given = past()\n  } catch {\n    return []\n  }\n  if (!Array.isArray(given)) return []\n  const carried = given.filter(\n    (e) =>\n      typeof e === 'object' &&\n      e !== null &&\n      Number.isSafeInteger(e.epoch) &&\n      e.epoch >= 1 &&\n      e.epoch < granted &&\n      e.secret instanceof Uint8Array &&\n      e.secret.length === 32 &&\n      Number.isSafeInteger(e.leftAt) &&\n      e.leftAt >= 0,\n  )\n  return epochsInWindow(carried, now)\n}\n\n/**", "\n/**", 1],
    ["      try {\n        if (refused) {\n          grant = encodeEpochGrant({\n            roomId,\n            authoritySk: opts.authoritySk,\n            device: request.device,\n            request: request.request,\n            now: now(),\n            refused,\n            credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n            expiresAt: opts.expiresAt,\n          })\n        } else {\n          const epoch = opts.current()\n          grant = encodeEpochGrant({\n            roomId,\n            authoritySk: opts.authoritySk,\n            device: request.device,\n            request: request.request,\n            now: now(),\n            epoch,\n            removed: [...opts.removed()],\n            ...(opts.members ? { members: [...opts.members()] } : {}),\n            ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),\n            credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n            expiresAt: opts.expiresAt,\n          })\n        }\n      } catch {", "      try {\n        grant = refused\n          ? encodeEpochGrant({\n              roomId,\n              authoritySk: opts.authoritySk,\n              device: request.device,\n              request: request.request,\n              now: now(),\n              refused,\n              credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n              expiresAt: opts.expiresAt,\n            })\n          : encodeEpochGrant({\n              roomId,\n              authoritySk: opts.authoritySk,\n              device: request.device,\n              request: request.request,\n              now: now(),\n              epoch: opts.current(),\n              removed: [...opts.removed()],\n              ...(opts.members ? { members: [...opts.members()] } : {}),\n              credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n              expiresAt: opts.expiresAt,\n            })\n      } catch {", 1],
  ],
}

const PQ_SEAL_CHANGES = {
  "src/credential.ts": [
    [
      "import { isPqSealCommitment, isSealPubkey, PQ_SEAL_TAG, SEAL_TAG } from './seal.js'\n",
      "import { isSealPubkey, SEAL_TAG } from './seal.js'\n",
      1,
    ],
    [
      "  seal?: string\n  /** Optional 64-hex SHA-256 commitment to the device's ML-KEM-768 seal key\n   *  (`pqSealCommitment(ek)`), binding the roster/request PQ key to the\n   *  participant's signature. Omitted, byte-identical to before. */\n  pqSeal?: string\n}",
      "  seal?: string\n}",
      1,
    ],
    [
      "  if (opts.seal !== undefined && !isSealPubkey(opts.seal)) throw new Error('a seal key must be an x-only public key on the curve')\n  if (opts.pqSeal !== undefined && !isPqSealCommitment(opts.pqSeal)) throw new Error('a pqseal commitment must be 32-byte hex')\n",
      "  if (opts.seal !== undefined && !isSealPubkey(opts.seal)) throw new Error('a seal key must be an x-only public key on the curve')\n",
      1,
    ],
    [
      "      ...(opts.seal !== undefined ? [[SEAL_TAG, opts.seal.toLowerCase()]] : []),\n      ...(opts.pqSeal !== undefined ? [[PQ_SEAL_TAG, opts.pqSeal.toLowerCase()]] : []),\n",
      "      ...(opts.seal !== undefined ? [[SEAL_TAG, opts.seal.toLowerCase()]] : []),\n",
      1,
    ],
  ],
  "src/invitation.ts": [
    [
      "import { DEFAULT_REPLY_DELAY_MS, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'\nimport { generatePqSealKey, hybridSealTo, openSealed, parsePqSealEk } from './seal.js'\n",
      "import { DEFAULT_REPLY_DELAY_MS, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'\n",
      1,
    ],
    [
      "  accountProof?: Event\n  /** Optional base64url ML-KEM-768 encapsulation key for 0-RTT hybrid PQ grant sealing. */\n  pq?: string\n}",
      "  accountProof?: Event\n}",
      1,
    ],
    [
      "  accountProof?: Event\n  /** Ephemeral ML-KEM-768 encapsulation key for 0-RTT hybrid PQ grant sealing. */\n  pqEk?: Uint8Array | string\n}",
      "  accountProof?: Event\n}",
      1,
    ],
    [
      "  verifiedParticipant?: string\n  /** Ephemeral ML-KEM-768 encapsulation key advertised by the requester. */\n  pqEk?: Uint8Array\n}",
      "  verifiedParticipant?: string\n}",
      1,
    ],
    [
      "    body.accountProof = opts.accountProof\n  }\n  if (opts.pqEk !== undefined) {\n    const ek = parsePqSealEk(opts.pqEk)\n    if (!ek) throw new Error('invalid ML-KEM-768 encapsulation key')\n    body.pq = base64urlnopad.encode(ek)\n  }\n",
      "    body.accountProof = opts.accountProof\n  }\n",
      1,
    ],
    [
      "    if (accountProofMatches(body.accountProof, { invitation: opts.invitation, device: decoded.device, participant: decoded.participant, now: event.created_at })) decoded.verifiedParticipant = decoded.participant\n    if (body.pq !== undefined) {\n      const ek = parsePqSealEk(body.pq)\n      if (!ek) return null\n      decoded.pqEk = ek\n    }\n    return decoded",
      "    if (accountProofMatches(body.accountProof, { invitation: opts.invitation, device: decoded.device, participant: decoded.participant, now: event.created_at })) decoded.verifiedParticipant = decoded.participant\n    return decoded",
      1,
    ],
    [
      "  approvedEpoch?: OwnerApprovedRoomEpoch\n  /** Ephemeral ML-KEM-768 encapsulation key from the requester's invitation request. */\n  pqEk?: Uint8Array | string\n}",
      "  approvedEpoch?: OwnerApprovedRoomEpoch\n}",
      1,
    ],
    [
      "  const pqEk = opts.pqEk !== undefined ? parsePqSealEk(opts.pqEk) : undefined\n  if (opts.pqEk !== undefined && !pqEk) throw new Error('invalid ML-KEM-768 encapsulation key')\n  const content = pqEk\n    ? hybridSealTo(JSON.stringify(body), opts.inviterSk, requester, pqEk)\n    : nip44.v2.encrypt(JSON.stringify(body), nip44.v2.utils.getConversationKey(opts.inviterSk, requester))\n  return finalizeEvent(\n    {\n      kind: KINDS.INVITATION_GRANT,\n      created_at: opts.now,\n      tags: [\n        ['d', deriveInvitationId(opts.invitation)],\n        ['p', requester],\n      ],\n      content,",
      "  const conversationKey = nip44.v2.utils.getConversationKey(opts.inviterSk, requester)\n  return finalizeEvent(\n    {\n      kind: KINDS.INVITATION_GRANT,\n      created_at: opts.now,\n      tags: [\n        ['d', deriveInvitationId(opts.invitation)],\n        ['p', requester],\n      ],\n      content: nip44.v2.encrypt(JSON.stringify(body), conversationKey),",
      1,
    ],
    [
      "  maxAgeSeconds?: number\n  /** Ephemeral 64-byte ML-KEM-768 seed paired with the request's `pqEk`. */\n  pqSeed?: Uint8Array\n}",
      "  maxAgeSeconds?: number\n}",
      1,
    ],
    [
      "  const pqKeys = opts.pqSeed ? [{ pqSeed: opts.pqSeed }] : []\n  const body = JSON.parse(openSealed(event.content, event.pubkey, opts.requesterSk, undefined, pqKeys)) as Record<string, unknown>",
      "  const conversationKey = nip44.v2.utils.getConversationKey(opts.requesterSk, event.pubkey)\n  const body = JSON.parse(nip44.v2.decrypt(event.content, conversationKey)) as Record<string, unknown>",
      1,
    ],
    [
      "            delegation,\n            ...(request.pqEk ? { pqEk: request.pqEk } : {}),\n            ...(opts.epoch ? { epoch: opts.epoch() } : {}),",
      "            delegation,\n            ...(opts.epoch ? { epoch: opts.epoch() } : {}),",
      1,
    ],
    [
      "  signal?: AbortSignal\n  /** Use an ephemeral ML-KEM-768 keypair for 0-RTT hybrid PQ grant sealing. Default `true`. */\n  pq?: boolean\n}",
      "  signal?: AbortSignal\n}",
      1,
    ],
    [
      "    let ownedKey: Uint8Array | undefined\n    const ephemeralPq = opts.pq !== false ? generatePqSealKey() : undefined\n    let request: Event | undefined",
      "    let ownedKey: Uint8Array | undefined\n    let request: Event | undefined",
      1,
    ],
    [
      "      ownedKey?.fill(0)\n      ephemeralPq?.seed.fill(0)\n      settle()",
      "      ownedKey?.fill(0)\n      settle()",
      1,
    ],
    [
      "        const admission = decode(event, {\n          invitation: opts.invitation,\n          requesterSk: ownedKey!,\n          request: request.id,\n          now: now(),\n          ...(ephemeralPq ? { pqSeed: ephemeralPq.seed } : {}),\n        })",
      "        const admission = decode(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })",
      1,
    ],
    [
      "        request = encodeInvitationRequest({ invitation: opts.invitation, requesterSk: ownedKey!, now: requestedAt,\n          ...(ephemeralPq ? { pqEk: ephemeralPq.ek } : {}),\n",
      "        request = encodeInvitationRequest({ invitation: opts.invitation, requesterSk: ownedKey!, now: requestedAt,\n",
      1,
    ],
  ],
  "src/epoch.ts": [
    [
      "import { KINDS, REKEY_SHARD_KIND } from './kinds.js'\nimport { deriveRoom } from './room.js'\nimport { verifyDeviceCredential } from './credential.js'\nimport { evaluateAccess } from './access.js'\nimport { verifyEventUncached } from './verify.js'\nimport {\n  SENDER_TAG,\n  generatePqSealKey,\n  newerCredential,\n  openSealed,\n  parsePqSealEk,\n  pqSealFromSeed,\n  sealSender,\n  sealTo,\n  type PqSealDecryptKey,\n} from './seal.js'",
      "import { KINDS } from './kinds.js'\nimport { deriveRoom } from './room.js'\nimport { verifyDeviceCredential } from './credential.js'\nimport { evaluateAccess } from './access.js'\nimport { verifyEventUncached } from './verify.js'\nimport { SENDER_TAG, newerCredential, openSealed, sealSender, sealTo } from './seal.js'",
      1,
    ],
    [
      "/** A rekey recipient: a device, the newest credential the sender holds\n *  for it, and optionally its ML-KEM-768 encapsulation key. */\nexport interface RekeyRecipient {\n  device: string\n  credential?: DeviceCredential\n  pqSeal?: Uint8Array | string\n}\n\nexport interface RekeyShardBody {\n  v: 1\n  epoch: number\n  rekey: string\n  part: number\n  keys: Record<string, string>\n}\n\nexport interface RekeyShardNotice {\n  epoch: number\n  rekeyId: string\n  part: number\n  secret?: Uint8Array\n  sealedMode?: 'pq-hybrid' | 'classical'\n}",
      "/** A rekey recipient: a device, and the newest credential the sender holds\n *  for it. */\nexport interface RekeyRecipient {\n  device: string\n  credential?: DeviceCredential\n}",
      1,
    ],
    [
      "      keys[device] = sealTo(plaintext, sender.sk, device, recipient.credential, recipient.pqSeal !== undefined ? { pqSeal: recipient.pqSeal } : undefined)\n",
      "      keys[device] = sealTo(plaintext, sender.sk, device, recipient.credential)\n",
      1,
    ],
    [
      "\nconst DEFAULT_REKEY_EVENT_BYTES = 64 * 1024\nconst shardUtf8 = new TextEncoder()\n\nfunction rekeyEventFrameBytes(event: Event): number {\n  return shardUtf8.encode(JSON.stringify(['EVENT', event])).length\n}\n\nfunction estimateNip44ContentLen(plaintextJson: string): number {\n  const byteLen = shardUtf8.encode(plaintextJson).length\n  if (byteLen < 1 || byteLen > 65_535) return Number.POSITIVE_INFINITY\n  const padded = nip44.v2.utils.calcPaddedLen(byteLen)\n  return Math.ceil((67 + padded) / 3) * 4\n}\n\nfunction estimateRekeyFrameBytes(\n  kind: number,\n  createdAt: number,\n  tags: string[][],\n  pubkey: string,\n  bodyJson: string,\n): number {\n  const contentLen = estimateNip44ContentLen(bodyJson)\n  if (!Number.isFinite(contentLen)) return Number.POSITIVE_INFINITY\n  // NIP-44 output is strictly ASCII base64, so overhead + contentLen is exact UTF-8 bytes.\n  const shell = shardUtf8.encode(\n    JSON.stringify(['EVENT', { id: '0'.repeat(64), pubkey, created_at: createdAt, kind, tags, content: '', sig: '0'.repeat(128) }]),\n  ).length\n  return shell + contentLen\n}\n\n/**\n * Encode a rekey, automatically splitting overflow recipient seals across\n * `REKEY_SHARD_KIND` (1466) events when a single kind-1462 event would exceed\n * `maxBytes` (default 64 KiB). When all seals fit, returns `[primary]` byte-\n * identical to `encodeRekeyEvent`. When split, forces `commit: true` on the\n * primary event so every shard recipient verifies its recovered secret against\n * the authority-signed commitment.\n */\nexport function encodeRekeyEvents(opts: EncodeRekeyOptions & { maxBytes?: number }): Event[] {\n  const maxBytes = opts.maxBytes ?? DEFAULT_REKEY_EVENT_BYTES\n  if (opts.closed || opts.recipients.length === 0) {\n    return [encodeRekeyEvent(opts)]\n  }\n\n  require32(opts.authoritySk, 'authority secret key')\n  require32(opts.next.secret, 'epoch secret')\n  const roomId = requireHex32(opts.roomId, 'room id')\n  const epoch = requireEpochNumber(opts.next.epoch)\n  if (epoch !== opts.current.epoch + 1) throw new Error('a rekey moves the room forward by exactly one epoch')\n  const removed = [...new Set(opts.removed.map((p) => requireHex32(p, 'removed participant')))].sort()\n  if (opts.scheduled && (removed.length > 0 || opts.closed)) throw new Error('a scheduled rekey removes nobody and does not close the room')\n  if (opts.destruct && !opts.closed) throw new Error('only a closing rekey can self-destruct the room')\n\n  const authority = getPublicKey(opts.authoritySk)\n  const sealed: SealedSecret = { v: 1, secret: base64urlnopad.encode(opts.next.secret) }\n  const plaintext = JSON.stringify(sealed)\n  const sender = oneTimeSenderOf(opts)\n  const entries: Array<[string, string]> = []\n  try {\n    const seenDevices = new Set<string>()\n    for (const raw of opts.recipients) {\n      const recipient = typeof raw === 'string' ? { device: raw } : raw\n      const device = requireHex32(recipient.device, 'recipient device')\n      if (seenDevices.has(device)) continue\n      seenDevices.add(device)\n      entries.push([device, sealTo(plaintext, sender.sk, device, recipient.credential, recipient.pqSeal !== undefined ? { pqSeal: recipient.pqSeal } : undefined)])\n    }\n  } finally {\n    sender.discard()\n  }\n\n  const primaryTags = withExpiration([\n    ['d', roomId],\n    ['epoch', String(epoch)],\n    ...sender.tags,\n  ], opts.expiresAt)\n\n  const primaryBodyJson = (subset: ReadonlyArray<[string, string]>, forceCommit: boolean): string => {\n    const keys: Record<string, string> = {}\n    for (const [device, cipher] of subset) keys[device] = cipher\n    const body: RekeyBody = {\n      v: 1,\n      epoch,\n      removed,\n      ...(opts.by !== undefined ? { by: requireHex32(opts.by, 'admin') } : {}),\n      ...(opts.scheduled ? { scheduled: true } : {}),\n      ...(forceCommit || opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),\n      ...(opts.members !== undefined ? { members: memberListOf(opts.members, removed) } : {}),\n      keys,\n    }\n    return JSON.stringify(body)\n  }\n\n  const signPrimary = (bodyJson: string): Event => finalizeEvent(\n    {\n      kind: KINDS.ROOM_REKEY,\n      created_at: opts.now,\n      tags: primaryTags,\n      content: nip44.v2.encrypt(bodyJson, opts.current.key),\n    },\n    opts.authoritySk,\n  )\n\n  const singleBody = primaryBodyJson(entries, false)\n  if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, singleBody) <= maxBytes) {\n    return [signPrimary(singleBody)]\n  }\n\n  // Binary search the largest prefix of entries fitting in the primary event (with commit: true).\n  const emptyBody = primaryBodyJson([], true)\n  if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, emptyBody) > maxBytes) {\n    return [signPrimary(singleBody)]\n  }\n  let lo = 0\n  let hi = entries.length\n  let bestPrimaryBody = emptyBody\n  while (lo < hi) {\n    const mid = Math.ceil((lo + hi) / 2)\n    const cand = primaryBodyJson(entries.slice(0, mid), true)\n    if (estimateRekeyFrameBytes(KINDS.ROOM_REKEY, opts.now, primaryTags, authority, cand) <= maxBytes) {\n      lo = mid\n      bestPrimaryBody = cand\n    } else {\n      hi = mid - 1\n    }\n  }\n  const primary = signPrimary(bestPrimaryBody)\n  if (rekeyEventFrameBytes(primary) > maxBytes) {\n    // Safety net: should never trigger because estimate is exact.\n    throw new Error('primary rekey exceeded maxBytes')\n  }\n\n  const out: Event[] = [primary]\n  let idx = lo\n  let part = 1\n  while (idx < entries.length) {\n    const shardTags = withExpiration([\n      ['d', roomId],\n      ['epoch', String(epoch)],\n      ['e', primary.id],\n      ['part', String(part)],\n      ...sender.tags,\n    ], opts.expiresAt)\n    const shardBodyJson = (subset: ReadonlyArray<[string, string]>): string => {\n      const keys: Record<string, string> = {}\n      for (const [device, cipher] of subset) keys[device] = cipher\n      const body: RekeyShardBody = { v: 1, epoch, rekey: primary.id, part, keys }\n      return JSON.stringify(body)\n    }\n\n    let sLo = 1\n    let sHi = entries.length - idx\n    let bestShardBody = shardBodyJson(entries.slice(idx, idx + 1))\n    if (estimateRekeyFrameBytes(REKEY_SHARD_KIND, opts.now, shardTags, authority, bestShardBody) > maxBytes) {\n      throw new Error('single rekey recipient exceeds maxBytes')\n    }\n    while (sLo < sHi) {\n      const mid = Math.ceil((sLo + sHi) / 2)\n      const cand = shardBodyJson(entries.slice(idx, idx + mid))\n      if (estimateRekeyFrameBytes(REKEY_SHARD_KIND, opts.now, shardTags, authority, cand) <= maxBytes) {\n        sLo = mid\n        bestShardBody = cand\n      } else {\n        sHi = mid - 1\n      }\n    }\n    out.push(\n      finalizeEvent(\n        {\n          kind: REKEY_SHARD_KIND,\n          created_at: opts.now,\n          tags: shardTags,\n          content: nip44.v2.encrypt(bestShardBody, opts.current.key),\n        },\n        opts.authoritySk,\n      ),\n    )\n    idx += sLo\n    part += 1\n  }\n  return out\n}\n",
      "",
      1,
    ],
    [
      "  secret?: Uint8Array\n  /** Whether this device's copy was opened with hybrid ML-KEM-768. Absent for classical NIP-44. */\n  sealedMode?: 'pq-hybrid'\n  /** The participants the authority listed as in the room. Absent from a",
      "  secret?: Uint8Array\n  /** The participants the authority listed as in the room. Absent from a",
      1,
    ],
    [
      "  sealSks?: readonly Uint8Array[]\n  /** Paired PQ + classical seal keys this device holds, newest first. */\n  pqSealKeys?: readonly PqSealDecryptKey[]\n}",
      "  sealSks?: readonly Uint8Array[]\n}",
      1,
    ],
    [
      "        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n          const secret = base64urlnopad.decode(sealed.secret)\n          if (secret.length === 32) {\n            notice.secret = secret\n            if (mine.startsWith('pq1.')) notice.sealedMode = 'pq-hybrid'\n          }\n        }",
      "        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n          const secret = base64urlnopad.decode(sealed.secret)\n          if (secret.length === 32) notice.secret = secret\n        }",
      1,
    ],
    [
      "\n/** Extract the authority-signed `commit` from a primary kind-1462 rekey event,\n *  used to verify split kind-1466 shard secrets without altering `RekeyNotice`. */\nexport function readRekeyCommit(\n  event: Event,\n  opts: PeekRekeyOptions & { current: EpochKeys },\n): string | undefined {\n  try {\n    const epoch = peekRekeyEvent(event, opts)\n    if (epoch === null || epoch !== opts.current.epoch + 1) return undefined\n    const body = JSON.parse(nip44.v2.decrypt(event.content, opts.current.key)) as Partial<RekeyBody>\n    if (body.v !== 1 || body.epoch !== epoch) return undefined\n    return typeof body.commit === 'string' && HEX64.test(body.commit) ? normaliseHex(body.commit) : undefined\n  } catch {\n    return undefined\n  }\n}\n\nexport interface DecodeRekeyShardOptions extends DecodeRekeyOptions {\n  /** Primary kind-1462 rekey event id; when supplied, the shard's `e` tag and body must match. */\n  primaryId?: string\n  /** Authority-signed commitment from the primary kind-1462 rekey; when supplied, the opened secret MUST match. */\n  expectedCommit?: string\n}\n\n/** Read a kind-1466 split-rekey shard event. Returns null on any validation failure. */\nexport function decodeRekeyShardEvent(event: Event, opts: DecodeRekeyShardOptions): RekeyShardNotice | null {\n  try {\n    if (event.kind !== REKEY_SHARD_KIND) return null\n    if (!hexEquals(event.pubkey, opts.authority)) return null\n    const roomId = requireHex32(opts.roomId, 'room id')\n    if (event.tags.find((t) => t[0] === 'd')?.[1]?.toLowerCase() !== roomId) return null\n    const epochTag = event.tags.find((t) => t[0] === 'epoch')?.[1]\n    if (epochTag === undefined || !/^[1-9][0-9]{0,6}$/.test(epochTag)) return null\n    const epoch = Number(epochTag)\n    if (epoch > MAX_EPOCH || epoch !== opts.current.epoch + 1) return null\n    const rekeyTag = event.tags.find((t) => t[0] === 'e')?.[1]\n    if (rekeyTag === undefined || !HEX64.test(rekeyTag)) return null\n    if (opts.primaryId !== undefined && !hexEquals(rekeyTag, opts.primaryId)) return null\n    const partTag = event.tags.find((t) => t[0] === 'part')?.[1]\n    if (partTag === undefined || !/^[1-9][0-9]{0,6}$/.test(partTag)) return null\n    const part = Number(partTag)\n    if (!verifyEventUncached(event)) return null\n\n    const body = JSON.parse(nip44.v2.decrypt(event.content, opts.current.key)) as Partial<RekeyShardBody>\n    if (\n      body.v !== 1 ||\n      body.epoch !== epoch ||\n      typeof body.rekey !== 'string' ||\n      !hexEquals(body.rekey, rekeyTag) ||\n      body.part !== part ||\n      typeof body.keys !== 'object' ||\n      body.keys === null\n    ) {\n      return null\n    }\n    const out: RekeyShardNotice = { epoch, rekeyId: normaliseHex(rekeyTag), part }\n    const device = getPublicKey(opts.deviceSk)\n    const mine = Object.entries(body.keys).find(([to]) => hexEquals(to, device))?.[1]\n    const sender = sealSender(event)\n    if (typeof mine === 'string' && sender !== null) {\n      try {\n        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n          const secret = base64urlnopad.decode(sealed.secret)\n          if (secret.length === 32) {\n            if (opts.expectedCommit !== undefined && !hexEquals(epochCommitment(roomId, epoch, secret), opts.expectedCommit)) {\n              secret.fill(0)\n              return null\n            }\n            out.secret = secret\n            out.sealedMode = mine.startsWith('pq1.') ? 'pq-hybrid' : 'classical'\n          }\n        }\n      } catch {\n        // Not readable by this device's keys.\n      }\n    }\n    return out\n  } catch {\n    return null\n  }\n}\n",
      "",
      1,
    ],
    [
      "  admission: string\n  /** Optional base64url-encoded ML-KEM-768 encapsulation key for hybrid PQ grant sealing. */\n  pq?: string\n}",
      "  admission: string\n}",
      1,
    ],
    [
      "  proof?: KindredProof\n  /** Optional ML-KEM-768 encapsulation key (raw 1,184 bytes or base64url). */\n  pqSeal?: Uint8Array | string\n  now: number",
      "  proof?: KindredProof\n  now: number",
      1,
    ],
    [
      "  const pqEk = opts.pqSeal !== undefined ? parsePqSealEk(opts.pqSeal) : undefined\n  if (opts.pqSeal !== undefined && !pqEk) throw new Error('invalid ML-KEM-768 encapsulation key')\n  const body: EpochRequestBody = {\n    v: 1,\n    credential: opts.credential,\n    ...(opts.proof ? { proof: opts.proof } : {}),\n    admission,\n    ...(pqEk ? { pq: base64urlnopad.encode(pqEk) } : {}),\n  }",
      "  const body: EpochRequestBody = { v: 1, credential: opts.credential, ...(opts.proof ? { proof: opts.proof } : {}), admission }",
      1,
    ],
    [
      "  request: string\n  pqSeal?: Uint8Array\n}",
      "  request: string\n}",
      1,
    ],
    [
      "    let pqSeal: Uint8Array | undefined\n    if (body.pq !== undefined) {\n      pqSeal = parsePqSealEk(body.pq)\n      if (!pqSeal) return null\n    }\n    return {\n      request: { device: verdict.device, participant: verdict.participant, request: event.id, ...(pqSeal ? { pqSeal } : {}) },\n      credential: body.credential,\n    }",
      "    return { request: { device: verdict.device, participant: verdict.participant, request: event.id }, credential: body.credential }",
      1,
    ],
    [
      "  credential?: DeviceCredential\n  /** Optional ML-KEM-768 encapsulation key for hybrid PQ grant sealing. */\n  pqSeal?: Uint8Array | string\n  /** Allow an uncommitted request-scoped `pqSeal` when `credential` carries no `pqseal` tag. */\n  allowUncommittedPq?: boolean\n  /** A conference room's end",
      "  credential?: DeviceCredential\n  /** A conference room's end",
      1,
    ],
    [
      "    content = sealTo(\n      JSON.stringify(body),\n      sender.sk,\n      device,\n      opts.credential,\n      opts.pqSeal !== undefined ? { pqSeal: opts.pqSeal, allowUncommittedPq: opts.allowUncommittedPq } : undefined,\n    )",
      "    content = sealTo(JSON.stringify(body), sender.sk, device, opts.credential)",
      1,
    ],
    [
      "  sealSks?: readonly Uint8Array[]\n  /** Paired PQ + classical seal keys this device holds, newest first. */\n  pqSealKeys?: readonly PqSealDecryptKey[]\n  request: string",
      "  sealSks?: readonly Uint8Array[]\n  request: string",
      1,
    ],
    [
      "    const body = JSON.parse(openSealed(event.content, sender, opts.deviceSk, opts.sealSks, opts.pqSealKeys)) as Partial<EpochGrantBody>",
      "    const body = JSON.parse(openSealed(event.content, sender, opts.deviceSk, opts.sealSks)) as Partial<EpochGrantBody>",
      1,
    ],
    [
      "  credentialFor?: (device: string) => DeviceCredential | undefined\n  /** Optional known ML-KEM-768 encapsulation key per device (from the roster). */\n  pqSealFor?: (device: string) => Uint8Array | string | undefined\n  /** Somebody the room",
      "  credentialFor?: (device: string) => DeviceCredential | undefined\n  /** Somebody the room",
      1,
    ],
    [
      "          try {\n            const sealCred = sealCredential(request, read.credential, opts.credentialFor, roomId, now())\n            let knownPq: Uint8Array | string | undefined\n            try { knownPq = opts.pqSealFor?.(request.device) } catch { knownPq = undefined }\n            const pqSeal = knownPq ?? request.pqSeal\n            if (refused) {\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                refused,\n                credential: sealCred,\n                ...(pqSeal !== undefined ? { pqSeal, allowUncommittedPq: knownPq === undefined } : {}),\n                expiresAt: opts.expiresAt,\n                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),\n              })\n            } else {\n              const epoch = opts.current()\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                epoch,\n                removed: [...opts.removed()],\n                ...(opts.members ? { members: [...opts.members()] } : {}),\n                ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),\n                credential: sealCred,\n                ...(pqSeal !== undefined ? { pqSeal, allowUncommittedPq: knownPq === undefined } : {}),\n                expiresAt: opts.expiresAt,\n                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),\n              })\n            }",
      "          try {\n            if (refused) {\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                refused,\n                credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n                expiresAt: opts.expiresAt,\n                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),\n              })\n            } else {\n              const epoch = opts.current()\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                epoch,\n                removed: [...opts.removed()],\n                ...(opts.members ? { members: [...opts.members()] } : {}),\n                ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),\n                credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n                expiresAt: opts.expiresAt,\n                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),\n              })\n            }",
      1,
    ],
    [
      "  sealSks?: () => readonly Uint8Array[]\n  /** Paired PQ + classical seal keys this device holds. */\n  pqSealKeys?: () => readonly PqSealDecryptKey[]\n  /** Optional explicit ML-KEM-768 encapsulation key advertised in this request. */\n  pqSeal?: Uint8Array | string\n  /** Set `true` to mint an ephemeral ML-KEM-768 keypair when `pqSeal` is omitted. */\n  pq?: boolean\n}",
      "  sealSks?: () => readonly Uint8Array[]\n}",
      1,
    ],
    [
      "  const device = getPublicKey(opts.deviceSk)\n  const ephemeralPq = opts.pq === true && opts.pqSeal === undefined ? generatePqSealKey() : undefined\n  const requestPq = opts.pqSeal !== undefined ? opts.pqSeal : ephemeralPq?.ek\n  const request = encodeEpochRequest({",
      "  const device = getPublicKey(opts.deviceSk)\n  const request = encodeEpochRequest({",
      1,
    ],
    [
      "    proof: opts.proof,\n    ...(requestPq !== undefined ? { pqSeal: requestPq } : {}),\n    now: now(),",
      "    proof: opts.proof,\n    now: now(),",
      1,
    ],
    [
      "      stopMembers()\n      ephemeralPq?.seed.fill(0)\n      settle()\n    }\n    const pqKeys = (): readonly PqSealDecryptKey[] => {\n      const caller = opts.pqSealKeys?.() ?? []\n      if (!ephemeralPq) return caller\n      return [{ pqSeed: ephemeralPq.seed, pqEk: ephemeralPq.ek }, ...caller]\n    }\n    unsub = opts.transport.subscribe([{ kinds: [KINDS.EPOCH_GRANT], '#d': [roomId], '#p': [device] }], (event) => {\n      const grant = decodeEpochGrant(event, {\n        roomId,\n        authority: opts.authority,\n        deviceSk: opts.deviceSk,\n        sealSks: opts.sealSks?.(),\n        pqSealKeys: pqKeys(),\n        request: request.id,",
      "      stopMembers()\n      settle()\n    }\n    unsub = opts.transport.subscribe([{ kinds: [KINDS.EPOCH_GRANT], '#d': [roomId], '#p': [device] }], (event) => {\n      const grant = decodeEpochGrant(event, {\n        roomId,\n        authority: opts.authority,\n        deviceSk: opts.deviceSk,\n        sealSks: opts.sealSks?.(),\n        request: request.id,",
      1,
    ],
  ],
}

/**
 * Seal keys (0.7.0, see docs/seal-key.md): a credential may name the
 * device's seal key, and rekeys and epoch grants are sealed to it instead of
 * the device key. With no seal key anywhere every event is byte-identical to
 * 0.6.0's. Declared as 0.7.0 text -> 0.6.0 text, generated hunk by hunk from
 * the diff with one line of context, and applied after `SCHEDULE_CHANGES`
 * and before everything else.
 */
const SEAL_CHANGES = {
  "src/credential.ts": [
    ["import type { DeviceCredential } from './types.js'\nimport { isSealPubkey, SEAL_TAG } from './seal.js'\n", "import type { DeviceCredential } from './types.js'\n", 1],
    ["  now?: () => number\n  /** The device's seal key for this credential: an x-only public key,\n   *  minted fresh for each credential, to which rekeys and epoch grants are\n   *  then sealed instead of the device key. See `seal.ts`. Omitted, the\n   *  credential is byte-identical to one minted before seal keys. */\n  seal?: string\n}", "  now?: () => number\n}", 1],
    ["  if (person && opts.expiresAt - now > PERSON_CREDENTIAL_MAX_SECONDS) throw new Error('a person credential may not run more than 30 days')\n  if (opts.seal !== undefined && !isSealPubkey(opts.seal)) throw new Error('a seal key must be an x-only public key on the curve')\n  const unsigned: UnsignedEvent = {", "  if (person && opts.expiresAt - now > PERSON_CREDENTIAL_MAX_SECONDS) throw new Error('a person credential may not run more than 30 days')\n  const unsigned: UnsignedEvent = {", 1],
    ["      ...(opts.label !== undefined ? [['label', opts.label]] : []),\n      ...(opts.seal !== undefined ? [[SEAL_TAG, opts.seal.toLowerCase()]] : []),\n    ],", "      ...(opts.label !== undefined ? [['label', opts.label]] : []),\n    ],", 1],
  ],
  "src/epoch.ts": [
    ["import { verifyEventUncached } from './verify.js'\nimport { newerCredential, openSealed, sealTo } from './seal.js'\nimport { withExpiration } from './expiration.js'", "import { verifyEventUncached } from './verify.js'\nimport { withExpiration } from './expiration.js'", 1],
    ["  /** Devices to seal the new secret for. Everybody still in the room,\n   *  except the removed participants' devices. A recipient given with its\n   *  newest credential is sealed to that credential's seal key, when it\n   *  names one; a bare device, to the device key (see `seal.ts`). The\n   *  `keys` map is keyed by device either way. */\n  recipients: ReadonlyArray<string | RekeyRecipient>\n  /** Participants removed at this step. Empty on a rekey that only turns", "  /** Devices to seal the new secret for. Everybody still in the room,\n   *  except the removed participants' devices. */\n  recipients: string[]\n  /** Participants removed at this step. Empty on a rekey that only turns", 1],
    ["\n/** A rekey recipient: a device, and the newest credential the sender holds\n *  for it. */\nexport interface RekeyRecipient {\n  device: string\n  credential?: DeviceCredential\n}\n\nfunction memberListOf(members: readonly string[], removed: readonly string[]): string[] {", "\nfunction memberListOf(members: readonly string[], removed: readonly string[]): string[] {", 1],
    ["  for (const raw of opts.closed ? [] : opts.recipients) {\n    const recipient = typeof raw === 'string' ? { device: raw } : raw\n    const device = requireHex32(recipient.device, 'recipient device')\n    keys[device] = sealTo(plaintext, opts.authoritySk, device, recipient.credential)\n  }", "  for (const raw of opts.closed ? [] : opts.recipients) {\n    const device = requireHex32(raw, 'recipient device')\n    keys[device] = nip44.v2.encrypt(plaintext, nip44.v2.utils.getConversationKey(opts.authoritySk, device))\n  }", 1],
    ["  deviceSk: Uint8Array\n  /** The seal key secrets this device holds, newest first, tried before\n   *  the device key (see `seal.ts`). */\n  sealSks?: readonly Uint8Array[]\n}", "  deviceSk: Uint8Array\n}", 1],
    ["    if (typeof mine === 'string') {\n      // A copy none of this device's keys opens is no copy: sealed to a\n      // seal key it has since erased, or one it never had. The rest of the\n      // rekey still says who was removed, so it is read without the secret,\n      // and the device asks for the epoch.\n      try {\n        const sealed = JSON.parse(openSealed(mine, event.pubkey, opts.deviceSk, opts.sealSks)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n          const secret = base64urlnopad.decode(sealed.secret)\n          if (secret.length === 32) notice.secret = secret\n        }\n      } catch {\n        // No secret, as above.\n      }", "    if (typeof mine === 'string') {\n      const sealed = JSON.parse(\n        nip44.v2.decrypt(mine, nip44.v2.utils.getConversationKey(opts.deviceSk, event.pubkey)),\n      ) as Partial<SealedSecret>\n      if (sealed.v === 1 && typeof sealed.secret === 'string') {\n        const secret = base64urlnopad.decode(sealed.secret)\n        if (secret.length === 32) notice.secret = secret\n      }", 1],
    ["export function decodeEpochRequest(event: Event, opts: DecodeEpochRequestOptions): EpochRequest | null {\n  const read = readEpochRequest(event, opts)\n  return read && read.request\n}\n\n/** `decodeEpochRequest`, keeping the credential the request was made\n *  under: what the desk seals its answer by. */\nfunction readEpochRequest(event: Event, opts: DecodeEpochRequestOptions): { request: EpochRequest; credential: DeviceCredential } | null {\n  try {", "export function decodeEpochRequest(event: Event, opts: DecodeEpochRequestOptions): EpochRequest | null {\n  try {", 1],
    ["    }\n    return { request: { device: verdict.device, participant: verdict.participant, request: event.id }, credential: body.credential }\n  } catch {", "    }\n    return { device: verdict.device, participant: verdict.participant, request: event.id }\n  } catch {", 1],
    ["  refused?: EpochRefusal\n  /** The newest credential the authority holds for the device: the grant\n   *  is sealed to its seal key when it names one (see `seal.ts`). */\n  credential?: DeviceCredential\n  /** A conference room's end, in unix seconds: the event carries it as a", "  refused?: EpochRefusal\n  /** A conference room's end, in unix seconds: the event carries it as a", 1],
    ["      ], opts.expiresAt),\n      content: sealTo(JSON.stringify(body), opts.authoritySk, device, opts.credential),\n    },", "      ], opts.expiresAt),\n      content: nip44.v2.encrypt(JSON.stringify(body), nip44.v2.utils.getConversationKey(opts.authoritySk, device)),\n    },", 1],
    ["  deviceSk: Uint8Array\n  /** The seal key secrets this device holds: see\n   *  `DecodeRekeyOptions.sealSks`. */\n  sealSks?: readonly Uint8Array[]\n  request: string", "  deviceSk: Uint8Array\n  request: string", 1],
    ["    if (addressed === undefined || !hexEquals(addressed, device)) return null\n    const body = JSON.parse(openSealed(event.content, event.pubkey, opts.deviceSk, opts.sealSks)) as Partial<EpochGrantBody>\n    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null", "    if (addressed === undefined || !hexEquals(addressed, device)) return null\n    const body = JSON.parse(\n      nip44.v2.decrypt(event.content, nip44.v2.utils.getConversationKey(opts.deviceSk, event.pubkey)),\n    ) as Partial<EpochGrantBody>\n    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null", 1],
    ["  members?: () => readonly string[]\n  /**\n   * The newest credential the authority has seen for a device, from the\n   * roster. An answer is sealed to the newer of this and the one the\n   * request carries, so a thief replaying a device's older, still-live\n   * credential is answered under the seal key the device minted since.\n   * Keep it monotone: a roster entry carrying an older credential than one\n   * already seen must not replace it, or the thief can publish one.\n   */\n  credentialFor?: (device: string) => DeviceCredential | undefined\n  /** Somebody the room does not know asked, after a removal: what an app", "  members?: () => readonly string[]\n  /** Somebody the room does not know asked, after a removal: what an app", 1],
    ["  expiresAt?: number\n}\n\n/**\n * The credential to seal an answer to: the one the request carries, unless\n * the room has seen a newer one for the same device and participant that\n * still verifies. Shared by both desks.\n */\nexport function sealCredential(\n  request: { device: string; participant: string },\n  presented: DeviceCredential,\n  credentialFor: ((device: string) => DeviceCredential | undefined) | undefined,\n  roomId: string,\n  now: number,\n): DeviceCredential {\n  let known: DeviceCredential | undefined\n  try {\n    known = credentialFor?.(request.device)\n  } catch {\n    known = undefined\n  }\n  if (!known) return presented\n  const verdict = verifyDeviceCredential(known, { roomId, now })\n  if (!verdict.ok || verdict.device !== normaliseHex(request.device) || verdict.participant !== normaliseHex(request.participant)) return presented\n  return newerCredential(presented, known)\n}", "  expiresAt?: number\n}", 1],
    ["      if (closed) return\n      const read = readEpochRequest(event, {\n        roomId,", "      if (closed) return\n      const request = decodeEpochRequest(event, {\n        roomId,", 1],
    ["      })\n      if (!read || answered.has(read.request.request)) return\n      const request = read.request\n      let refused: EpochRefusal | undefined", "      })\n      if (!request || answered.has(request.request)) return\n      let refused: EpochRefusal | undefined", 1],
    ["        grant = refused\n          ? encodeEpochGrant({\n              roomId,\n              authoritySk: opts.authoritySk,\n              device: request.device,\n              request: request.request,\n              now: now(),\n              refused,\n              credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n              expiresAt: opts.expiresAt,\n            })\n          : encodeEpochGrant({", "        grant = refused\n          ? encodeEpochGrant({ roomId, authoritySk: opts.authoritySk, device: request.device, request: request.request, now: now(), refused, expiresAt: opts.expiresAt })\n          : encodeEpochGrant({", 1],
    ["              ...(opts.members ? { members: [...opts.members()] } : {}),\n              credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n              expiresAt: opts.expiresAt,", "              ...(opts.members ? { members: [...opts.members()] } : {}),\n              expiresAt: opts.expiresAt,", 1],
    ["  onUnknown?: () => void\n  /** The seal key secrets this device holds. Asked on every answer,\n   *  because a credential may renew while the ask is out. */\n  sealSks?: () => readonly Uint8Array[]\n}", "  onUnknown?: () => void\n}", 1],
    ["    unsub = opts.transport.subscribe([{ kinds: [KINDS.EPOCH_GRANT], '#d': [roomId], '#p': [device] }], (event) => {\n      const grant = decodeEpochGrant(event, {\n        roomId,\n        authority: opts.authority,\n        deviceSk: opts.deviceSk,\n        sealSks: opts.sealSks?.(),\n        request: request.id,\n        now: now(),\n      })\n      if (!grant) return", "    unsub = opts.transport.subscribe([{ kinds: [KINDS.EPOCH_GRANT], '#d': [roomId], '#p': [device] }], (event) => {\n      const grant = decodeEpochGrant(event, { roomId, authority: opts.authority, deviceSk: opts.deviceSk, request: request.id, now: now() })\n      if (!grant) return", 1],
  ],
}

/**
 * `src/credential.ts` carries exactly two deliberate additions from the
 * pinned source, both part of the forgesworn/kithmoot#205 fix (see
 * EXTRACTION.md "The #205 fix"): the `RestampedCredentialExpiryError` class,
 * and the mint-time check that throws it. Everything else in the file must
 * still be byte-identical, so this strips both declared blocks - and only
 * those blocks, each matched verbatim - before doing the same whole-file
 * comparison every other moved module gets. If either block's text ever
 * drifts from what is declared here, the strip fails to match and the
 * comparison below fails loudly rather than silently accepting unrelated
 * drift.
 */
{
  const KIT_ONLY_BLOCKS = [
    "\n\n/**\n * Thrown by `createDeviceCredential` when a remote signer's restamped\n * `created_at` would make the requested expiry run longer than 30 days from\n * it - see the comment at the throw site, and forgesworn/kithmoot issue 205\n * (CHANGELOG.md has the full writeup and a link).\n * Typed (rather than a plain `Error`) so a caller can distinguish this from\n * the other, unrelated failure modes above it (wrong key, wrong terms, bad\n * signature) and retry with a shorter margin specifically in this case.\n */\nexport class RestampedCredentialExpiryError extends Error {\n  /** How far over the 30-day cap the signed `created_at` pushed the\n   *  requested expiry, in seconds. Always positive. A caller retrying with\n   *  a shorter margin needs to shorten by at least this much. */\n  readonly overBySeconds: number\n  constructor(overBySeconds: number) {\n    super('the signer restamped created_at, and the requested expiry now runs longer than 30 days from it')\n    this.name = 'RestampedCredentialExpiryError'\n    this.overBySeconds = overBySeconds\n  }\n}",
    "\n\n  // forgesworn/kithmoot#205: a remote signer (a bunker, a phone) may restamp\n  // `created_at` to its own, earlier clock. `verifyDeviceCredential` measures\n  // the 30-day cap from the SIGNED `created_at`, not from `now` above - so a\n  // person credential requested near the cap can come back already unable to\n  // verify anywhere (\"longer than 30 days\"), even though nothing here was\n  // asked for more than 30 days. Re-check with the verifier's own\n  // measurement and fail loudly at mint time, rather than handing back a\n  // credential doomed to be refused everywhere it is presented. Callers that\n  // hit this can retry with a shorter `expiresAt` margin.\n  if (person && opts.expiresAt - signed.created_at > PERSON_CREDENTIAL_MAX_SECONDS) {\n    throw new RestampedCredentialExpiryError(opts.expiresAt - signed.created_at - PERSON_CREDENTIAL_MAX_SECONDS)\n  }",
  ]
  let kitText = readKit('src/credential.ts')
  const sourceText = readAtCommit('src/credential.ts')
  let missing = false
  for (const [kit, source, count] of [...PQ_SEAL_CHANGES['src/credential.ts'], ...SEAL_CHANGES['src/credential.ts']]) {
    const found = kitText.split(kit).length - 1
    if (found !== count) {
      failures += 1
      missing = true
      console.error(`FAIL (declared change): src/credential.ts carries ${found} (not ${count}) of ${JSON.stringify(kit.trim().split('\n')[0].slice(0, 60))}... - update diff-source.mjs or restore it`)
      continue
    }
    kitText = kitText.split(kit).join(source)
  }
  let stripped = kitText
  for (const block of KIT_ONLY_BLOCKS) {
    const idx = stripped.indexOf(block)
    if (idx === -1) {
      failures += 1
      missing = true
      console.error('FAIL (declared diff): src/credential.ts does not contain a declared #205 block verbatim - update diff-source.mjs or restore the block')
      continue
    }
    stripped = stripped.slice(0, idx) + stripped.slice(idx + block.length)
  }
  if (!missing) {
    if (stripped !== sourceText) {
      failures += 1
      console.error('FAIL (whole file, minus declared #205 blocks): src/credential.ts differs from src/credential.ts@' + sourceCommit + ' beyond the declared import rewrites and the #205 blocks')
      printFirstDiffLine(stripped, sourceText, 'src/credential.ts')
    } else {
      console.log(`ok   (whole file, minus declared #205 blocks): src/credential.ts == src/credential.ts@${sourceCommit}`)
    }
  }
}
/**
 * Conference rooms (0.3.0, see EXTRACTION.md "Conference rooms"): a room
 * with a fixed end, carried as a NIP-40 expiration on its group invitation,
 * its retirement and its epoch events. That adds an optional `endsAt` /
 * `expiresAt` to `invitation.ts`, `persistent-invitation.ts` and `epoch.ts`
 * and nothing else: with it absent every event is byte-identical to before.
 *
 * Each declared change is `[kit text, pinned source text, count]`: the kit
 * text must occur exactly `count` times, and is put back to the source text
 * before the usual whole-file comparison. A change that drifts from what is
 * declared here stops matching its count and fails loudly, so nothing else
 * can hide behind it.
 */
const CONFERENCE_CHANGES = {
  "src/epoch.ts": [
    ["\nimport { withExpiration } from './expiration.js'", "", 1],
    ["\n  /** A conference room's end, in unix seconds: the event carries it as a\n   *  NIP-40 expiration (see `withExpiration`). Omit for a room with no end. */\n  expiresAt?: number", "", 3],
    ["tags: withExpiration([", "tags: [", 3],
    ["], opts.expiresAt),", "],", 3],
    ["\n  /** A conference room's end: every grant carries it as an expiration. */\n  expiresAt?: number", "", 1],
    [", refused, expiresAt: opts.expiresAt })", ", refused })", 1],
    ["\n              expiresAt: opts.expiresAt,", "", 1],
    ["\n  /** A conference room's end: the request carries it as an expiration. */\n  expiresAt?: number", "", 1],
    ["\n    expiresAt: opts.expiresAt,", "", 1],
  ],
  "src/invitation.ts": [
    ["\nimport { withExpiration } from './expiration.js'", "", 1],
    ["\n  /** A conference room's end, in unix seconds: the tombstone carries the\n   * same NIP-40 expiration as the invitation it retires, and lapses with it. */\n  endsAt?: number", "", 1],
    ["tags: withExpiration([['d', deriveInvitationId(opts.invitation)]], opts.endsAt),", "tags: [['d', deriveInvitationId(opts.invitation)]],", 1],
  ],
  "src/persistent-invitation.ts": [
    ["\nimport { isRoomEnds, requireRoomEnds } from './expiration.js'", "", 1],
    ["\n  /** When the room ends, in unix seconds: a conference room. Absent for a\n   *  group that runs until somebody ends it. */\n  endsAt?: number", "", 1],
    ["\n  /** A conference room's end, in unix seconds: after `now` and no more than\n   *  30 days beyond it. Carried in the body and as a NIP-40 expiration, so\n   *  relays drop the invitation when the room ends. */\n  endsAt?: number", "", 1],
    ["\n  const ends = opts.endsAt === undefined ? undefined : requireRoomEnds(opts.endsAt, opts.now)", "", 1],
    ["tags: ends === undefined ? [['d', deriveInvitationId(opts.invitation)]] : [['d', deriveInvitationId(opts.invitation)], ['expiration', String(ends)]],", "tags: [['d', deriveInvitationId(opts.invitation)]],", 1],
    ["secret: base64urlnopad.encode(opts.roomSecret), ...(ends === undefined ? {} : { ends }),", "secret: base64urlnopad.encode(opts.roomSecret),", 1],
    ["    // A conference room's end rides in the body and, for relays, as a NIP-40\n    // expiration. The two must agree: a tag with no body end, a second tag,\n    // or an end that is not a whole number of seconds is refused outright.\n    const ends = body.ends === undefined ? undefined : isRoomEnds(body.ends) ? body.ends : null\n    const expirations = event.tags.filter(t => t[0] === 'expiration')\n    if (ends === null || expirations.length > 1) return null\n    if (expirations.length === 1 && (ends === undefined || expirations[0][1] !== String(ends))) return null\n    return ends === undefined ? { secret, persistent: true, epoch: 0 } : { secret, persistent: true, epoch: 0, endsAt: ends }", "    return { secret, persistent: true, epoch: 0 }", 1],
    ["\n        // Two signed copies that disagree on when the room ends: the earlier\n        // end stands, so a stale copy can never keep a room open longer.\n        if (admission?.endsAt !== undefined && (decoded.endsAt === undefined || decoded.endsAt > admission.endsAt)) decoded.endsAt = admission.endsAt", "", 1],
  ],
}

/**
 * Room relays (0.4.0, see EXTRACTION.md "Room relays"): the room's own relays
 * in the group invitation body, after `ends`. Declared the same way, but as
 * 0.4.0 text -> 0.3.0 text, and applied before the conference changes, which
 * then take the 0.3.0 text back to the pinned source as before.
 */
const ROOM_RELAY_CHANGES = {
  "src/persistent-invitation.ts": [
    ["\nimport { isInvitationRelays, requireInvitationRelays } from './invitation-relays.js'", "", 1],
    ["\n  /** The room's own relays, as its inviter signed them: every member's pool\n   *  includes them. Absent from an invitation written before 0.4.0. */\n  relays?: string[]", "", 1],
    ["\n  /** The room's own relays: one to eight distinct safe URLs in canonical\n   *  form (see `isInvitationRelays`), else it throws. Omitted, the body is\n   *  byte-identical to 0.3.0's. */\n  relays?: readonly string[]", "", 1],
    ["\n  const relays = opts.relays === undefined ? undefined : requireInvitationRelays(opts.relays)", "", 1],
    [" ...(ends === undefined ? {} : { ends }), ...(relays === undefined ? {} : { relays }),", " ...(ends === undefined ? {} : { ends }),", 1],
    ["    // The room's relays, when the body names them, must be a list the encoder\n    // would write; a malformed one refuses the envelope rather than half of it.\n    if (body.relays !== undefined && !isInvitationRelays(body.relays)) return null\n    const admission: PersistentRoomAdmission = ends === undefined ? { secret, persistent: true, epoch: 0 } : { secret, persistent: true, epoch: 0, endsAt: ends }\n    if (body.relays !== undefined) admission.relays = [...body.relays]\n    return admission", "    return ends === undefined ? { secret, persistent: true, epoch: 0 } : { secret, persistent: true, epoch: 0, endsAt: ends }", 1],
    ["\n    let relaysAt = -1", "", 1],
    ["\n        // Two signed copies that disagree on the room's relays: the newest\n        // copy that names any stands. A copy naming none (an older writer)\n        // says nothing about them, and on equal timestamps the first heard stays.\n        if (decoded.relays !== undefined && event.created_at > relaysAt) relaysAt = event.created_at\n        else if (admission?.relays !== undefined) decoded.relays = admission.relays", "", 1],
  ],
}

/**
 * Member epoch catch-up (unreleased, see EXTRACTION.md "Member epoch
 * catch-up" and docs/member-epoch-catch-up.md): an optional `commit` on the
 * rekey encoder, written into the body only when asked, and an optional
 * `members` source on `requestRoomEpoch`. With both absent every event is
 * byte-identical to 0.4.0's and the function behaves as before. Declared as
 * new text -> 0.4.0 text and applied first, before the conference changes
 * take the 0.4.0 text back to the pinned source.
 */
const MEMBER_EPOCH_CHANGES = {
  "src/epoch.ts": [
    ["\nimport { epochCommitment } from './epoch-commit.js'", "", 1],
    ["\nimport type { MemberEpochSource } from './member-epoch.js'", "", 1],
    ["\n  /** `epochCommitment(roomId, epoch, secret)`: lets a member hand this epoch\n   *  on and the requester check it. Absent from a rekey written without it. */\n  commit?: string", "", 1],
    ["\n  /** Write the epoch commitment into the body, so any current member can\n   *  bring a device that missed this rekey up to date (see\n   *  `member-epoch.ts`). Omitted, the event is byte-identical to before. */\n  commit?: boolean", "", 1],
    ["\n    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),", "", 1],
    ["\n  /** Ask the room's current members too (`memberEpochSource`): the first\n   *  answer that checks out, the authority's or a member's, settles it. */\n  members?: MemberEpochSource", "", 1],
    ["\n    let stopMembers = () => {}", "", 1],
    ["\n      stopMembers()\n      settle()", "\n      settle()", 1],
    ["\n    if (opts.members && !settled) {\n      stopMembers = opts.members.start((grant) => finish(() => resolve(grant)))\n      if (settled) stopMembers()\n    }", "", 1],
    // The epochs a member grant carried past, typed on the grant (0.5.1).
    ["  | {\n      epoch: RoomEpoch | { epoch: 0 }\n      removed: string[]\n      /** Present on a member's answer through `requestRoomEpoch({ members })`:\n       *  the epochs it carried between the requester's and `epoch`. See\n       *  `MemberEpochGrant.passed`. The authority's own answer has none. */\n      passed?: RoomEpoch[]\n      refused?: undefined\n    }", "  | { epoch: RoomEpoch | { epoch: 0 }; removed: string[]; refused?: undefined }", 1],
  ],
}

/**
 * The known-members gate (#207, unreleased): a rekey and an authority grant
 * may carry the room's member list, the desk takes `known`, `members` and
 * `onUnknown`, refuses an unknown participant with `unknown` once anybody
 * has been removed, and the requester waits on `unknown` instead of giving
 * up. With no removal and no member list every event is byte-identical to
 * 0.5.1's. Declared as new text -> 0.5.1 text, generated hunk by hunk from
 * the diff with one line of context, and applied before everything else.
 */
const KNOWN_MEMBERS_CHANGES = {
  "src/epoch.ts": [
    ["\n/** A participant list as a body carries it: lower-case, deduplicated and\n *  sorted, or undefined when the field is absent or is not a list of keys.\n *  Undefined is the safe reading, since it makes nobody known. */\nexport function readMemberList(raw: unknown): string[] | undefined {\n  if (!Array.isArray(raw) || !raw.every((p) => typeof p === 'string' && HEX64.test(p))) return undefined\n  return [...new Set((raw as string[]).map(normaliseHex))].sort()\n}\n\nfunction requireHex32(value: string, what: string): string {", "\nfunction requireHex32(value: string, what: string): string {", 1],
    ["  commit?: string\n  /** The participants the authority knows to be in the room as it rekeys,\n   *  removed ones excepted. A member desk hands an epoch on only to\n   *  participants it knows once anyone has been removed (#207). Absent\n   *  from a rekey written without it. */\n  members?: string[]\n  /** Device pubkey to a NIP-44 envelope, from the authority to that device,", "  commit?: string\n  /** Device pubkey to a NIP-44 envelope, from the authority to that device,", 1],
    ["  commit?: boolean\n  /** Every participant the authority knows to be in the room, not only the\n   *  ones present now: a member who is offline as the room rekeys is still\n   *  a member. Removed participants are dropped. Omitted, the event is\n   *  byte-identical to before. */\n  members?: string[]\n  now: number", "  commit?: boolean\n  now: number", 1],
    ["  expiresAt?: number\n}\n\nfunction memberListOf(members: readonly string[], removed: readonly string[]): string[] {\n  const out = new Set(members.map((p) => requireHex32(p, 'member participant')))\n  for (const p of removed) out.delete(normaliseHex(p))\n  return [...out].sort()\n}", "  expiresAt?: number\n}", 1],
    ["    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),\n    ...(opts.members !== undefined ? { members: memberListOf(opts.members, removed) } : {}),\n    keys,", "    ...(opts.commit ? { commit: epochCommitment(roomId, epoch, opts.next.secret) } : {}),\n    keys,", 1],
    ["  secret?: Uint8Array\n  /** The participants the authority listed as in the room. Absent from a\n   *  rekey written without the list. */\n  members?: string[]\n  /** True for a current-state grant, whose removed list is cumulative.", "  secret?: Uint8Array\n  /** True for a current-state grant, whose removed list is cumulative.", 1],
    ["    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    const members = readMemberList(body.members)\n    if (members) notice.members = members\n    const device = getPublicKey(opts.deviceSk)", "    if (typeof body.by === 'string' && HEX64.test(body.by)) notice.by = normaliseHex(body.by)\n    const device = getPublicKey(opts.deviceSk)", 1],
    ["\n/** How often a desk reports the same unknown participant while they keep\n *  asking: often enough that a missed \"let them in?\" comes back, rarely\n *  enough that it is not a nag. */\nexport const REPORT_UNKNOWN_EVERY_SECONDS = 60\n\n/** Why the authority would not hand an epoch over. `unknown` is not final:\n *  the room has removed somebody, and does not yet know this participant,\n *  so it waits for a member to let them in (#207). */\nexport type EpochRefusal = 'removed' | 'closed' | 'unknown'\n", "\n/** Why the authority would not hand an epoch over. */\nexport type EpochRefusal = 'removed' | 'closed'\n", 1],
    ["  removed?: string[]\n  members?: string[]\n  refused?: EpochRefusal", "  removed?: string[]\n  refused?: EpochRefusal", 1],
    ["  removed?: string[]\n  /** The participants the authority knows, so the requester's own member\n   *  desk knows them too. Omitted, the body is as before. */\n  members?: string[]\n  refused?: EpochRefusal", "  removed?: string[]\n  refused?: EpochRefusal", 1],
    ["    body.removed = [...new Set((opts.removed ?? []).map((p) => requireHex32(p, 'removed participant')))].sort()\n    if (opts.members !== undefined) body.members = memberListOf(opts.members, body.removed)\n  }", "    body.removed = [...new Set((opts.removed ?? []).map((p) => requireHex32(p, 'removed participant')))].sort()\n  }", 1],
    ["      passed?: RoomEpoch[]\n      /** The participants the room knows, when the answer carried them. */\n      members?: string[]\n      refused?: undefined", "      passed?: RoomEpoch[]\n      refused?: undefined", 1],
    ["    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null\n    if (body.refused === 'removed' || body.refused === 'closed' || body.refused === 'unknown') return { refused: body.refused }\n    if (!Number.isSafeInteger(body.epoch) || (body.epoch as number) < 0 || (body.epoch as number) > MAX_EPOCH) return null", "    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null\n    if (body.refused === 'removed' || body.refused === 'closed') return { refused: body.refused }\n    if (!Number.isSafeInteger(body.epoch) || (body.epoch as number) < 0 || (body.epoch as number) > MAX_EPOCH) return null", 1],
    ["      : []\n    const members = readMemberList(body.members)\n    const listed = members ? { members } : {}\n    if (body.epoch === 0) return { epoch: { epoch: 0 }, removed, ...listed }\n    if (typeof body.secret !== 'string') return null", "      : []\n    if (body.epoch === 0) return { epoch: { epoch: 0 }, removed }\n    if (typeof body.secret !== 'string') return null", 1],
    ["    if (secret.length !== 32) return null\n    return { epoch: { epoch: body.epoch as number, secret }, removed, ...listed }\n  } catch {", "    if (secret.length !== 32) return null\n    return { epoch: { epoch: body.epoch as number, secret }, removed }\n  } catch {", 1],
    ["  closed?: () => boolean\n  /**\n   * Whether the room knows this participant: on the authority's member\n   * list, in the room now, or let in. Consulted only once somebody has been\n   * removed, and then everybody else is answered `unknown` (#207). Without\n   * it, after a removal, nobody is known. Asked on every request.\n   */\n  known?: (participant: string) => boolean\n  /** The participants to tell a granted device about, so its own member\n   *  desk knows them too. Asked on every grant. */\n  members?: () => readonly string[]\n  /** Somebody the room does not know asked, after a removal: what an app\n   *  turns into \"let them in?\". Called once per participant, and again\n   *  every `reportUnknownEvery` seconds while they keep asking. Letting them in\n   *  is making `known` say yes; the requester's next ask is then granted. */\n  onUnknown?: (request: EpochRequest) => void\n  /** Seconds before a participant still unknown and still asking is\n   *  reported again. Default 60. */\n  reportUnknownEvery?: number\n  policy?: RoomPolicy", "  closed?: () => boolean\n  policy?: RoomPolicy", 1],
    [" * all: a stranger learns nothing, not even that a desk is here.\n *\n * The admission proof is made under the epoch-0 room key, which a removed\n * member still holds, so removal by participant alone is undone by a fresh\n * key (#207). Once anyone has been removed the desk therefore grants only\n * to participants the room knows (`known`), and answers anybody else\n * `unknown` until a member lets them in. A room that has never removed\n * anybody is answered exactly as before.\n */", " * all: a stranger learns nothing, not even that a desk is here.\n */", 1],
    ["  const answered = new Set<string>()\n  /** Requests answered `unknown`, which the requester sends again while it\n   *  waits: answered again only once they are known. */\n  const waiting = new Set<string>()\n  /** When each unknown participant was last reported through `onUnknown`,\n   *  so one still waiting is reported again only after `reportUnknownEvery`. */\n  const reported = new Map<string, number>()\n  const bound = (set: Set<string>): void => {\n    if (set.size > 256) set.delete(set.values().next().value!)\n  }\n  let closed = false", "  const answered = new Set<string>()\n  let closed = false", 1],
    ["      if (!request || answered.has(request.request)) return\n      let refused: EpochRefusal | undefined", "      if (!request || answered.has(request.request)) return\n      answered.add(request.request)\n      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      let refused: EpochRefusal | undefined", 1],
    ["      else if (opts.removed().has(request.participant)) refused = 'removed'\n      else if (opts.removed().size > 0 && !opts.known?.(request.participant)) refused = 'unknown'\n      if (refused === 'unknown') {\n        if (waiting.has(request.request)) return\n        waiting.add(request.request)\n        bound(waiting)\n      } else {\n        waiting.delete(request.request)\n        answered.add(request.request)\n        bound(answered)\n      }\n      let grant: Event", "      else if (opts.removed().has(request.participant)) refused = 'removed'\n      let grant: Event", 1],
    ["              removed: [...opts.removed()],\n              ...(opts.members ? { members: [...opts.members()] } : {}),\n              expiresAt: opts.expiresAt,", "              removed: [...opts.removed()],\n              expiresAt: opts.expiresAt,", 1],
    ["      opts.transport.publish(grant).catch(() => {})\n      if (refused === 'unknown' && now() - (reported.get(request.participant) ?? -Infinity) >= (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS)) {\n        reported.set(request.participant, now())\n        if (reported.size > 256) reported.delete(reported.keys().next().value!)\n        opts.onUnknown?.(request)\n      }\n      if (!refused) reported.delete(request.participant)\n      if (refused) opts.onRefused?.(request, refused)", "      opts.transport.publish(grant).catch(() => {})\n      if (refused) opts.onRefused?.(request, refused)", 1],
    ["  members?: MemberEpochSource\n  /** The authority said the room does not know this participant yet. Not\n   *  final: the ask goes on, and a member letting them in settles it. */\n  onUnknown?: () => void\n}", "  members?: MemberEpochSource\n}", 1],
    ["  constructor(refused: EpochRefusal) {\n    super(\n      refused === 'removed'\n        ? 'you were removed from this room'\n        : refused === 'unknown'\n          ? 'nobody in this room has let you in yet'\n          : 'this room has been closed',\n    )\n    this.name = 'EpochRefusedError'", "  constructor(refused: EpochRefusal) {\n    super(refused === 'removed' ? 'you were removed from this room' : 'this room has been closed')\n    this.name = 'EpochRefusedError'", 1],
    [" *  with `EpochRefusedError` on a refusal, and with a plain error when\n *  nobody answers inside the timeout. `unknown` is not final: the ask goes\n *  on, and only a timeout after it rejects, with `EpochRefusedError`. */\nexport function requestRoomEpoch(opts: RequestRoomEpochOptions): Promise<Exclude<EpochGrant, { refused: EpochRefusal }>> {", " *  with `EpochRefusedError` on a refusal, and with a plain error when\n *  nobody answers inside the timeout. */\nexport function requestRoomEpoch(opts: RequestRoomEpochOptions): Promise<Exclude<EpochGrant, { refused: EpochRefusal }>> {", 1],
    ["    let stopMembers = () => {}\n    let unknown = false\n    const finish = (settle: () => void): void => {", "    let stopMembers = () => {}\n    const finish = (settle: () => void): void => {", 1],
    ["      if (!grant) return\n      if (grant.refused === 'unknown') {\n        if (!unknown) opts.onUnknown?.()\n        unknown = true\n      } else if (grant.refused) finish(() => reject(new EpochRefusedError(grant.refused)))\n      else finish(() => resolve(grant))", "      if (!grant) return\n      if (grant.refused) finish(() => reject(new EpochRefusedError(grant.refused)))\n      else finish(() => resolve(grant))", 1],
    ["    expiry = setTimeout(\n      () =>\n        finish(() =>\n          reject(unknown ? new EpochRefusedError('unknown') : new Error('the room has moved to a newer epoch and its keeper is not answering')),\n        ),\n      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,", "    expiry = setTimeout(\n      () => finish(() => reject(new Error('the room has moved to a newer epoch and its keeper is not answering'))),\n      opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,", 1]
  ],
}

/** Exact retry-state changes, reversed before earlier invitation changes.
 * No encoder, kind, tag, derivation label or signed envelope changes. */
const INVITATION_RETRY_CHANGES = {
  "src/invitation.ts": [
    [
      "  onGrantPublished?: (request: InvitationRequest) => void\n  /** A publication attempt failed, or approval came after request expiry.\n   * A valid retry may recover; no admission callback follows a failed send. */\n  onGrantFailed?: (request: InvitationRequest, error: unknown) => void\n",
      "  onGrantPublished?: (request: InvitationRequest) => void\n  /** Publication failed, or approval came after the request expired.\n   * No admission callback is made. */\n  onGrantFailed?: (request: InvitationRequest, error: unknown) => void\n",
      1
    ],
    [
      "  /**\n   * Asked once per fresh signed request, when present. Return true to let the\n   * request in, false to leave it unanswered: there is no refusal on the\n",
      "  /**\n   * Asked before every grant, when present. Return true to let the\n   * request in, false to leave it unanswered: there is no refusal on the\n",
      1
    ],
    [
      "  const invitationId = deriveInvitationId(opts.invitation)\n  // Keep each live decision, including refusals and pending approval, until\n  // its authenticated request expires. Evicting a live entry could re-prompt\n  // or mint fresh authority for the same signed request.\n  const requests = new Map<string, { createdAt: number; idle(): boolean; retry(): void }>()\n  const delayRange = opts.grantDelayMs ?? (opts.coordinate ? DEFAULT_REPLY_DELAY_MS : undefined)\n",
      "  const invitationId = deriveInvitationId(opts.invitation)\n  const answered = new Set<string>()\n  const delayRange = opts.grantDelayMs ?? (opts.coordinate ? DEFAULT_REPLY_DELAY_MS : undefined)\n",
      1
    ],
    [
      "  const grantSeen = new Set<string>()\n  const bound = (set: Set<string>): void => {\n",
      "  const grantSeen = new Set<string>()\n  /** Requests this responder has already stood down for once. */\n  const stoodDown = new Set<string>()\n  const bound = (set: Set<string>): void => {\n",
      1
    ],
    [
      "    waits.clear()\n    requests.clear()\n    grantSeen.clear()\n    unsubRequests()\n",
      "    waits.clear()\n    unsubRequests()\n",
      1
    ],
    [
      "      // admitted delegate must not answer the request that admitted itself.\n      if (!request || hexEquals(request.device, responder)) return\n      const existing = requests.get(request.request)\n      if (existing) { existing.retry(); return }\n      const at = now()\n      for (const [id, state] of requests) {\n        if (state.idle() && at - state.createdAt > INVITATION_MAX_AGE_SECONDS) requests.delete(id)\n      }\n      // Saturation refuses new work rather than forgetting a live decision.\n      if (requests.size >= 256) return\n      let approved = !opts.admit\n      let deciding = !approved\n      let busy = false\n      let stoodDown = false\n      let acknowledged = false\n      let grant: Event | undefined\n      const state = { createdAt: event.created_at, idle: () => !deciding && !busy, retry: () => { if (approved && !busy) grantLater() } }\n      requests.set(request.request, state)\n      grantSeen.delete(normaliseHex(request.device))\n      const current = (): boolean => !closed && requests.get(request.request) === state\n      const fresh = (): boolean => {\n        if (!current()) return false\n        if (!decodeInvitationRequest(event, { invitation: opts.invitation, now: now() })) {\n          try { opts.onGrantFailed?.(request, new Error('the invitation request expired before admission')) } catch { /* Observer only. */ }\n          return false\n        }\n        // Reusing a signed grant must not extend the responder's authority.\n        const authority = verifyInvitationDelegation(opts.invitation, delegation, now())\n        if (authority === null || !hexEquals(authority, responder)) { close(); return false }\n        return true\n      }\n      const grantNow = (): void => {\n        if (!fresh()) { busy = false; return }\n        try {\n          grant ??= encodeInvitationGrant({\n            invitation: opts.invitation,\n",
      "      // admitted delegate must not answer the request that admitted itself.\n      if (!request || hexEquals(request.device, responder) || answered.has(request.request)) return\n      answered.add(request.request)\n      // A long-running public room must not grow this replay guard without\n      // bound. Duplicate requests are harmless after eviction: they only\n      // cause the same encrypted grant to be sent again.\n      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      grantSeen.delete(normaliseHex(request.device))\n      const grantNow = (): void => {\n        if (closed) return\n        if (!decodeInvitationRequest(event, { invitation: opts.invitation, now: now() })) {\n          try { opts.onGrantFailed?.(request, new Error('the invitation request expired before admission')) } catch { /* Observer only. */ }\n          return\n        }\n        let grant: Event\n        try {\n          grant = encodeInvitationGrant({\n            invitation: opts.invitation,\n",
      1
    ],
    [
      "        }\n        // The first ephemeral grant may precede the guest's subscription.\n        // A retry sends this exact envelope, never new delegation or approval.\n        Promise.resolve()\n          .then(async () => {\n            if (!fresh()) return\n            await opts.transport.publish(grant!)\n            if (!current() || acknowledged) return\n            acknowledged = true\n            // Observer acknowledgement is once per request, not per retry.\n            try { opts.onGrantPublished?.(request) } catch { /* Observer only. */ }\n            try { opts.onAdmitted?.(request.device) } catch { /* Observer only. */ }\n          })\n          .catch(error => {\n            if (current()) {\n              try { opts.onGrantFailed?.(request, error) } catch { /* Observer only. */ }\n            }\n          })\n          .finally(() => { busy = false })\n      }\n      const grantAfterWait = (): void => {\n        if (!fresh()) { busy = false; return }\n        if (opts.coordinate && grantSeen.has(normaliseHex(request.device)) && !stoodDown) {\n          // Stand down at most once. The retry retains the original approval.\n          stoodDown = true\n          busy = false\n          return\n        }\n        grantNow()\n",
      "        }\n        // The decision to approve and the publication of its grant are\n        // separate states. A rejected send must never look like admission.\n        Promise.resolve()\n          .then(() => { if (!closed) return opts.transport.publish(grant) })\n          .then(() => {\n            if (closed) return\n            // One observer throwing must not change the publish outcome or\n            // prevent an independent observer from hearing it.\n            try { opts.onGrantPublished?.(request) } catch { /* Observer only. */ }\n            try { opts.onAdmitted?.(request.device) } catch { /* Observer only. */ }\n          }, error => {\n            if (!closed) opts.onGrantFailed?.(request, error)\n          })\n          .catch(() => { /* A failure observer cannot escape the relay loop. */ })\n      }\n      const grantAfterWait = (): void => {\n        if (closed) return\n        if (opts.coordinate && grantSeen.has(normaliseHex(request.device)) && !stoodDown.has(request.request)) {\n          // Somebody else answered. Forget the request, so that if their\n          // grant was false the requester's retry is answered after all.\n          stoodDown.add(request.request)\n          bound(stoodDown)\n          answered.delete(request.request)\n          return\n        }\n        stoodDown.delete(request.request)\n        grantNow()\n",
      1
    ],
    [
      "      const grantLater = (): void => {\n        if (!current() || busy) return\n        busy = true\n        const delay = delayRange ? replyDelay(delayRange, random) : 0\n        if (delay === 0) { grantAfterWait(); return }\n        if (waits.size >= 256) { busy = false; return }\n        let cancel = (): void => {}\n",
      "      const grantLater = (): void => {\n        if (closed) return\n        const delay = delayRange ? replyDelay(delayRange, random) : 0\n        if (delay === 0) { grantAfterWait(); return }\n        // Bounded, as the epoch desk's queue is: a request turned away while\n        // it is full is forgotten, and answered when it is retried.\n        if (waits.size >= 256) { answered.delete(request.request); return }\n        let cancel = (): void => {}\n",
      1
    ],
    [
      "      }\n      if (approved) { grantLater(); return }\n      // Pending and declined decisions stay cached. Duplicates cannot ask\n      // again, race approval, or publish before the original decision.\n      Promise.resolve()\n        .then(() => current() ? opts.admit!(request) : false)\n        .then((yes) => { deciding = false; if (yes && current()) { approved = true; grantLater() } })\n        .catch(() => { deciding = false })\n    },\n",
      "      }\n      // A request stood down for was approved already: not asked again.\n      if (!opts.admit || stoodDown.has(request.request)) { grantLater(); return }\n      // A host that asks first answers later, if at all. Never awaited in\n      // the relay callback, and a hook that throws declines.\n      Promise.resolve()\n        .then(() => opts.admit!(request))\n        .then((yes) => { if (yes) grantLater() })\n        .catch(() => {})\n    },\n",
      1
    ]
  ]
}

/**
 * Quiet automatic replies (unreleased, see EXTRACTION.md "Quiet automatic
 * replies"): the authority desk waits a random `replyDelayMs` before any
 * answer and rations its refusals (`refuseAgainAfter`,
 * `maxRefusalsPerMinute`, and `reportUnknownEvery` for `unknown`); the
 * invitation responder takes opt-in `grantDelayMs` and `coordinate`. What
 * every event says is unchanged; only whether and when it is sent. Declared
 * as new text -> 0.12.0 text, generated hunk by hunk from the diff with one
 * line of context, and applied before everything else.
 */
const QUIET_REPLY_CHANGES = {
  "src/epoch.ts": [
    ["import type { MemberEpochSource } from './member-epoch.js'\nimport { DEFAULT_REPLY_DELAY_MS, REFUSE_AGAIN_AFTER_SECONDS, RefusalLimiter, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'\n", "import type { MemberEpochSource } from './member-epoch.js'\n", 1],
    ["  /** Seconds before a participant still unknown and still asking is\n   *  reported again. Default 60. An `unknown` answer goes on the wire at\n   *  the same cadence: a fresh request inside it is reported to nobody and\n   *  answered with silence. */\n  reportUnknownEvery?: number", "  /** Seconds before a participant still unknown and still asking is\n   *  reported again. Default 60. */\n  reportUnknownEvery?: number", 1],
    ["  onGranted?: (request: EpochRequest) => void\n  /** Called for every refusal, including one the limits below kept off the\n   *  wire. */\n  onRefused?: (request: EpochRequest, why: EpochRefusal) => void", "  onGranted?: (request: EpochRequest) => void\n  onRefused?: (request: EpochRequest, why: EpochRefusal) => void", 1],
    ["  expiresAt?: number\n  /** Seconds before the same participant is sent a `removed` or `closed`\n   *  refusal again. Default 3600 (`REFUSE_AGAIN_AFTER_SECONDS`). A request\n   *  inside it is not answered, so the asker times out instead. */\n  refuseAgainAfter?: number\n  /** Refusals of any kind published in any 60 seconds, whoever asks.\n   *  Default 20 (`MAX_REFUSALS_PER_MINUTE`). Grants are never limited. */\n  maxRefusalsPerMinute?: number\n  /** The random wait, in milliseconds, before any answer is published,\n   *  grant or refusal. Default `[500, 2000]` (`DEFAULT_REPLY_DELAY_MS`);\n   *  `[0, 0]` answers at once, as before. */\n  replyDelayMs?: ReplyDelayRange\n  /** For tests: a source of numbers in [0, 1). Default `Math.random`. */\n  random?: () => number\n  /** For tests: how the wait is timed. Default `setTimeout`. */\n  schedule?: ReplySchedule\n}", "  expiresAt?: number\n}", 1],
    [" * anybody is answered exactly as before.\n *\n * Every answer waits a random `replyDelayMs` first, and refusals are\n * rationed: one a participant per `refuseAgainAfter` (per\n * `reportUnknownEvery` for `unknown`), and `maxRefusalsPerMinute` in all.\n * A removed member who still holds the room key can otherwise ask with\n * fresh requests for ever and time each signed reply, which tells them\n * when the authority is online. What an answer says is unchanged.\n */", " * anybody is answered exactly as before.\n */", 1],
    ["  }\n  const refusals = new RefusalLimiter({ perMinute: opts.maxRefusalsPerMinute })\n  const delayRange = opts.replyDelayMs ?? DEFAULT_REPLY_DELAY_MS\n  const random = opts.random ?? Math.random\n  const schedule = opts.schedule ?? defaultReplySchedule\n  /** Requests waiting out their delay, each with how to cancel it. Bounded:\n   *  a request turned away while it is full is answered on its retry. */\n  const pending = new Map<string, () => void>()\n  let closed = false", "  }\n  let closed = false", 1],
    ["      })\n      if (!read || answered.has(read.request.request) || pending.has(read.request.request)) return\n      const request = read.request", "      })\n      if (!read || answered.has(read.request.request)) return\n      const request = read.request", 1],
    ["      const request = read.request\n      const reply = (): void => {\n        pending.delete(request.request)\n        if (closed) return\n        let refused: EpochRefusal | undefined\n        if (opts.closed?.()) refused = 'closed'\n        else if (opts.removed().has(request.participant)) refused = 'removed'\n        else if (opts.removed().size > 0 && !opts.known?.(request.participant)) refused = 'unknown'\n        if (refused === 'unknown') {\n          if (waiting.has(request.request)) return\n          waiting.add(request.request)\n          bound(waiting)\n        } else {\n          waiting.delete(request.request)\n          answered.add(request.request)\n          bound(answered)\n        }\n        const quiet = refused !== undefined && !refusals.allow(\n          request.participant,\n          refused === 'unknown' ? (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS) : (opts.refuseAgainAfter ?? REFUSE_AGAIN_AFTER_SECONDS),\n          now(),\n        )\n        if (!quiet) {\n          let grant: Event\n          try {\n            if (refused) {\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                refused,\n                credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n                expiresAt: opts.expiresAt,\n              })\n            } else {\n              const epoch = opts.current()\n              grant = encodeEpochGrant({\n                roomId,\n                authoritySk: opts.authoritySk,\n                device: request.device,\n                request: request.request,\n                now: now(),\n                epoch,\n                removed: [...opts.removed()],\n                ...(opts.members ? { members: [...opts.members()] } : {}),\n                ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),\n                credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n                expiresAt: opts.expiresAt,\n              })\n            }\n          } catch {\n            return\n          }\n          opts.transport.publish(grant).catch(() => {})\n        }\n        if (refused === 'unknown' && now() - (reported.get(request.participant) ?? -Infinity) >= (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS)) {\n          reported.set(request.participant, now())\n          if (reported.size > 256) reported.delete(reported.keys().next().value!)\n          opts.onUnknown?.(request)\n        }\n        if (!refused) reported.delete(request.participant)\n        if (!refused) refusals.forget(request.participant)\n        if (refused) opts.onRefused?.(request, refused)\n        else opts.onGranted?.(request)\n      }", "      const request = read.request\n      let refused: EpochRefusal | undefined\n      if (opts.closed?.()) refused = 'closed'\n      else if (opts.removed().has(request.participant)) refused = 'removed'\n      else if (opts.removed().size > 0 && !opts.known?.(request.participant)) refused = 'unknown'\n      if (refused === 'unknown') {\n        if (waiting.has(request.request)) return\n        waiting.add(request.request)\n        bound(waiting)\n      } else {\n        waiting.delete(request.request)\n        answered.add(request.request)\n        bound(answered)\n      }", 1],
    ["      }\n      const delay = replyDelay(delayRange, random)\n      if (delay === 0) {\n        reply()\n        return", "      }\n      let grant: Event\n      try {\n        if (refused) {\n          grant = encodeEpochGrant({\n            roomId,\n            authoritySk: opts.authoritySk,\n            device: request.device,\n            request: request.request,\n            now: now(),\n            refused,\n            credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n            expiresAt: opts.expiresAt,\n          })\n        } else {\n          const epoch = opts.current()\n          grant = encodeEpochGrant({\n            roomId,\n            authoritySk: opts.authoritySk,\n            device: request.device,\n            request: request.request,\n            now: now(),\n            epoch,\n            removed: [...opts.removed()],\n            ...(opts.members ? { members: [...opts.members()] } : {}),\n            ...(opts.past ? { passed: passedFor(opts.past, epoch.epoch, now()) } : {}),\n            credential: sealCredential(request, read.credential, opts.credentialFor, roomId, now()),\n            expiresAt: opts.expiresAt,\n          })\n        }\n      } catch {\n        return", 1],
    ["      }\n      if (pending.size >= 256) return\n      pending.set(request.request, () => {})\n      const cancel = schedule(reply, delay)\n      if (pending.has(request.request)) pending.set(request.request, cancel)\n    },", "      }\n      opts.transport.publish(grant).catch(() => {})\n      if (refused === 'unknown' && now() - (reported.get(request.participant) ?? -Infinity) >= (opts.reportUnknownEvery ?? REPORT_UNKNOWN_EVERY_SECONDS)) {\n        reported.set(request.participant, now())\n        if (reported.size > 256) reported.delete(reported.keys().next().value!)\n        opts.onUnknown?.(request)\n      }\n      if (!refused) reported.delete(request.participant)\n      if (refused) opts.onRefused?.(request, refused)\n      else opts.onGranted?.(request)\n    },", 1],
    ["      closed = true\n      for (const cancel of pending.values()) cancel()\n      pending.clear()\n      unsub()", "      closed = true\n      unsub()", 1],
  ],
  "src/invitation.ts": [
    ["import { decodeInvitationDecline, InvitationDeclinedError } from './invitation-decline.js'\nimport { DEFAULT_REPLY_DELAY_MS, defaultReplySchedule, replyDelay, type ReplyDelayRange, type ReplySchedule } from './quiet-reply.js'\n", "import { decodeInvitationDecline, InvitationDeclinedError } from './invitation-decline.js'\n", 1],
    ["  admit?: (request: InvitationRequest) => boolean | Promise<boolean>\n  /**\n   * Wait a random time in this range, in milliseconds, before publishing\n   * each grant, after `admit` when there is one. Absent, a grant goes out\n   * as soon as it is decided, as it always has (or after\n   * `DEFAULT_REPLY_DELAY_MS` when `coordinate` is set). For a device that\n   * answers automatically: an instant answer under the same key tells\n   * whoever holds the link when that device is online.\n   */\n  grantDelayMs?: ReplyDelayRange\n  /**\n   * Several of the room's devices answer the same link: wait first, and\n   * stand down if another responder's grant to the same requester appears\n   * during the wait, so normally one device answers. Waits\n   * `grantDelayMs`, default `[500, 2000]`. A grant is seen by its public\n   * tags only, so anyone holding the link could post a false one; this\n   * responder stands down at most once per request, and answers the\n   * requester's next retry. Absent or false, nothing changes and no extra\n   * subscription is opened.\n   */\n  coordinate?: boolean\n  /** For tests: a source of numbers in [0, 1). Default `Math.random`. */\n  random?: () => number\n  /** For tests: how the wait is timed. Default `setTimeout`. */\n  schedule?: ReplySchedule\n}", "  admit?: (request: InvitationRequest) => boolean | Promise<boolean>\n}", 1],
    ["  const answered = new Set<string>()\n  const delayRange = opts.grantDelayMs ?? (opts.coordinate ? DEFAULT_REPLY_DELAY_MS : undefined)\n  const random = opts.random ?? Math.random\n  const schedule = opts.schedule ?? defaultReplySchedule\n  /** Grants waiting out their delay, each as how to cancel it. */\n  const waits = new Set<() => void>()\n  /** Requesting devices another responder's grant was seen for since their\n   *  request reached this one. Only with `coordinate`. */\n  const grantSeen = new Set<string>()\n  /** Requests this responder has already stood down for once. */\n  const stoodDown = new Set<string>()\n  const bound = (set: Set<string>): void => {\n    if (set.size > 256) set.delete(set.values().next().value!)\n  }\n  let closed = false", "  const answered = new Set<string>()\n  let closed = false", 1],
    ["  let unsubRetirement = () => {}\n  let unsubGrants = () => {}\n  const close = (): void => {", "  let unsubRetirement = () => {}\n  const close = (): void => {", 1],
    ["    closed = true\n    for (const cancel of waits) cancel()\n    waits.clear()\n    unsubRequests()", "    closed = true\n    unsubRequests()", 1],
    ["    unsubRetirement()\n    unsubGrants()\n  }", "    unsubRetirement()\n  }", 1],
    ["\n  if (opts.coordinate) {\n    unsubGrants = opts.transport.subscribe(\n      [{ kinds: [KINDS.INVITATION_GRANT], '#d': [invitationId] }],\n      (event) => {\n        if (closed || hexEquals(event.pubkey, responder)) return\n        const to = event.tags.find((t) => t[0] === 'p')?.[1]\n        if (to === undefined || !/^[0-9a-f]{64}$/i.test(to)) return\n        grantSeen.add(normaliseHex(to))\n        bound(grantSeen)\n      },\n    )\n  }\n\n  unsubRequests = opts.transport.subscribe(", "\n  unsubRequests = opts.transport.subscribe(", 1],
    ["      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      grantSeen.delete(normaliseHex(request.device))\n      const grantNow = (): void => {", "      if (answered.size > 256) answered.delete(answered.values().next().value!)\n      const grantNow = (): void => {", 1],
    ["      }\n      const grantAfterWait = (): void => {\n        if (closed) return\n        if (opts.coordinate && grantSeen.has(normaliseHex(request.device)) && !stoodDown.has(request.request)) {\n          // Somebody else answered. Forget the request, so that if their\n          // grant was false the requester's retry is answered after all.\n          stoodDown.add(request.request)\n          bound(stoodDown)\n          answered.delete(request.request)\n          return\n        }\n        stoodDown.delete(request.request)\n        grantNow()\n      }\n      const grantLater = (): void => {\n        if (closed) return\n        const delay = delayRange ? replyDelay(delayRange, random) : 0\n        if (delay === 0) { grantAfterWait(); return }\n        // Bounded, as the epoch desk's queue is: a request turned away while\n        // it is full is forgotten, and answered when it is retried.\n        if (waits.size >= 256) { answered.delete(request.request); return }\n        let cancel = (): void => {}\n        let done = false\n        cancel = schedule(() => { done = true; waits.delete(cancel); grantAfterWait() }, delay)\n        if (!done) waits.add(cancel)\n      }\n      // A request stood down for was approved already: not asked again.\n      if (!opts.admit || stoodDown.has(request.request)) { grantLater(); return }\n      // A host that asks first answers later, if at all. Never awaited in", "      }\n      if (!opts.admit) { grantNow(); return }\n      // A host that asks first answers later, if at all. Never awaited in", 1],
    ["        .then(() => opts.admit!(request))\n        .then((yes) => { if (yes) grantLater() })\n        .catch(() => {})", "        .then(() => opts.admit!(request))\n        .then((yes) => { if (yes) grantNow() })\n        .catch(() => {})", 1],
  ],
}

/**
 * The desk's one-time sender switch (unreleased): `hostRoomEpoch` takes
 * `oneTimeSender` and passes it to every grant. Off by default. Declared as
 * new text -> previous text, generated hunk by hunk from the diff with one
 * line of context, and applied before everything else.
 */
const HOST_ONE_TIME_SENDER_CHANGES = {
  "src/epoch.ts": [
    ["  expiresAt?: number\n  /** Seal every grant from a one-time key (`EncodeEpochGrantOptions.oneTimeSender`).\n   *  Off by default; turn it on only once every client reads one-time\n   *  senders (fold-kit 0.13.0 and the clients built on it). */\n  oneTimeSender?: boolean\n  /** Seconds before the same participant is sent a `removed` or `closed`\n", "  expiresAt?: number\n  /** Seconds before the same participant is sent a `removed` or `closed`\n", 1],
    ["                expiresAt: opts.expiresAt,\n                ...(opts.oneTimeSender ? { oneTimeSender: true } : {}),\n              })\n", "                expiresAt: opts.expiresAt,\n              })\n", 2],
  ],
}

/**
 * One-time senders (0.13.0, see docs/seal-key.md "One-time senders"):
 * `encodeRekeyEvent` and `encodeEpochGrant` take `oneTimeSender`, which seals
 * the copies from a fresh key named in a `from` tag, and both readers open a
 * copy from the key `sealSender` names. Omitted, every event is
 * byte-identical to before. Declared as new text -> previous text, generated
 * hunk by hunk from the diff with one line of context, and applied before
 * everything else.
 */
const ONE_TIME_SENDER_CHANGES = {
  "src/epoch.ts": [
    ["import { nip44 } from 'nostr-tools'\nimport { finalizeEvent, generateSecretKey, getPublicKey, type Event } from 'nostr-tools/pure'\nimport { hexEquals, normaliseHex } from './hex.js'\n", "import { nip44 } from 'nostr-tools'\nimport { finalizeEvent, getPublicKey, type Event } from 'nostr-tools/pure'\nimport { hexEquals, normaliseHex } from './hex.js'\n", 1],
    ["import { verifyEventUncached } from './verify.js'\nimport { SENDER_TAG, newerCredential, openSealed, sealSender, sealTo } from './seal.js'\nimport { withExpiration } from './expiration.js'\n", "import { verifyEventUncached } from './verify.js'\nimport { newerCredential, openSealed, sealTo } from './seal.js'\nimport { withExpiration } from './expiration.js'\n", 1],
    ["  expiresAt?: number\n  /** Seal the copies from a one-time key, named in a `from` tag and\n   *  discarded once they are sealed, instead of from the authority's key.\n   *  Readers from fold-kit 0.13.0 open either; an older reader opens no copy\n   *  from a one-time key, so turn this on only once readers have shipped\n   *  (docs/seal-key.md, \"One-time senders\"). Omitted, the event is\n   *  byte-identical to before. */\n  oneTimeSender?: boolean\n}\n", "  expiresAt?: number\n}\n", 2],
    ["\n/** The key a rekey or grant seals from: the authority's own, or, with\n *  `oneTimeSender`, a fresh one named in a `from` tag and zeroed once used. */\nfunction oneTimeSenderOf(opts: { authoritySk: Uint8Array; oneTimeSender?: boolean }): { sk: Uint8Array; tags: string[][]; discard: () => void } {\n  if (!opts.oneTimeSender) return { sk: opts.authoritySk, tags: [], discard: () => {} }\n  const sk = generateSecretKey()\n  return { sk, tags: [[SENDER_TAG, getPublicKey(sk)]], discard: () => sk.fill(0) }\n}\n\n/** Announce the next epoch. See the module comment for what this is. */\n", "\n/** Announce the next epoch. See the module comment for what this is. */\n", 1],
    ["  const plaintext = JSON.stringify(sealed)\n  const sender = oneTimeSenderOf(opts)\n  try {\n    for (const raw of opts.closed ? [] : opts.recipients) {\n      const recipient = typeof raw === 'string' ? { device: raw } : raw\n      const device = requireHex32(recipient.device, 'recipient device')\n      keys[device] = sealTo(plaintext, sender.sk, device, recipient.credential)\n    }\n  } finally {\n    sender.discard()\n  }\n", "  const plaintext = JSON.stringify(sealed)\n  for (const raw of opts.closed ? [] : opts.recipients) {\n    const recipient = typeof raw === 'string' ? { device: raw } : raw\n    const device = requireHex32(recipient.device, 'recipient device')\n    keys[device] = sealTo(plaintext, opts.authoritySk, device, recipient.credential)\n  }\n", 1],
    ["        ['epoch', String(epoch)],\n        ...sender.tags,\n      ], opts.expiresAt),\n", "        ['epoch', String(epoch)],\n      ], opts.expiresAt),\n", 1],
    ["    const mine = Object.entries(body.keys).find(([to]) => hexEquals(to, device))?.[1]\n    const sender = sealSender(event)\n    if (typeof mine === 'string' && sender !== null) {\n      // A copy none of this device's keys opens is no copy: sealed to a\n", "    const mine = Object.entries(body.keys).find(([to]) => hexEquals(to, device))?.[1]\n    if (typeof mine === 'string') {\n      // A copy none of this device's keys opens is no copy: sealed to a\n", 1],
    ["      try {\n        const sealed = JSON.parse(openSealed(mine, sender, opts.deviceSk, opts.sealSks)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n", "      try {\n        const sealed = JSON.parse(openSealed(mine, event.pubkey, opts.deviceSk, opts.sealSks)) as Partial<SealedSecret>\n        if (sealed.v === 1 && typeof sealed.secret === 'string') {\n", 1],
    ["  }\n  const sender = oneTimeSenderOf(opts)\n  let content: string\n  try {\n    content = sealTo(JSON.stringify(body), sender.sk, device, opts.credential)\n  } finally {\n    sender.discard()\n  }\n  return finalizeEvent(\n", "  }\n  return finalizeEvent(\n", 1],
    ["        ['p', device],\n        ...sender.tags,\n      ], opts.expiresAt),\n      content,\n    },\n", "        ['p', device],\n      ], opts.expiresAt),\n      content: sealTo(JSON.stringify(body), opts.authoritySk, device, opts.credential),\n    },\n", 1],
    ["    if (addressed === undefined || !hexEquals(addressed, device)) return null\n    const sender = sealSender(event)\n    if (sender === null) return null\n    const body = JSON.parse(openSealed(event.content, sender, opts.deviceSk, opts.sealSks)) as Partial<EpochGrantBody>\n    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null\n", "    if (addressed === undefined || !hexEquals(addressed, device)) return null\n    const body = JSON.parse(openSealed(event.content, event.pubkey, opts.deviceSk, opts.sealSks)) as Partial<EpochGrantBody>\n    if (body.v !== 1 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null\n", 1],
  ],
}

/**
 * The group invitation encoder refuses to sign an event over the strict
 * evidence carrier's limits (16,384 bytes, 64 tags, eight strings a tag), so
 * the authority never signs what the evidence reader must refuse. Declared as
 * the newer text -> the older text and applied first, before every other
 * change set.
 */
const EVIDENCE_CARRIER_CHANGES = {
  "src/persistent-invitation.ts": [
    ["\nimport { requireEvidenceCarrierLimits } from './evidence-carrier.js'", "", 1],
    ["  return requireEvidenceCarrierLimits(finalizeEvent({\n    kind: KINDS.GROUP_INVITATION,", "  return finalizeEvent({\n    kind: KINDS.GROUP_INVITATION,", 1],
    ["  }, opts.inviterSk), 'group invitation')\n}", "  }, opts.inviterSk)\n}", 1],
  ],
}

/**
 * Room storage nodes (0.14.0, see EXTRACTION.md "Room storage nodes"): the
 * room's group storage nodes in the group invitation body, after `relays`, and
 * `storageAt` on the admission. With no `storage` the body is byte-identical to
 * 0.13.0's. Declared as 0.14.0 text -> 0.13.0 text and applied first, before
 * every other change set.
 */
const STORAGE_CHANGES = {
  "src/persistent-invitation.ts": [
    ["\nimport { isInvitationStorage, requireInvitationStorage } from './invitation-storage.js'", "", 1],
    ["\n  /** The room's group storage nodes, as its authority last signed them; `[]`\n   *  when it withdrew them all. Absent from an invitation written before\n   *  0.14.0, or when no copy names them. */\n  storage?: string[]\n  /** The `created_at` of the copy whose `storage` stood: present exactly when\n   *  `storage` is. A client uses it as the record's version. */\n  storageAt?: number", "", 1],
    ["\n  /** The room's group storage nodes: zero to eight canonical node base URLs,\n   *  one per host (see `isInvitationStorage`), else it throws. `[]` says the\n   *  authority withdrew every node. Written after `relays`. Omitted, the body\n   *  is byte-identical to 0.13.0's. */\n  storage?: readonly string[]", "", 1],
    ["\n  const storage = opts.storage === undefined ? undefined : requireInvitationStorage(opts.storage)", "", 1],
    [" ...(relays === undefined ? {} : { relays }), ...(storage === undefined ? {} : { storage }),", " ...(relays === undefined ? {} : { relays }),", 1],
    ["    // The same for the room's storage nodes: `[]` is valid (withdrawn), a\n    // malformed list refuses the envelope.\n    if (body.storage !== undefined && !isInvitationStorage(body.storage)) return null\n", "", 1],
    ["    if (body.storage !== undefined) { admission.storage = [...body.storage]; admission.storageAt = event.created_at }\n", "", 1],
    ["    let storageAt = -1\n", "", 1],
    ["        // The storage nodes merge the same way, independently of the relays:\n        // the newest copy that names them stands, `[]` included; a copy that\n        // names none says nothing, so the keeper's plain copy never erases\n        // the list; on equal timestamps the first heard stays.\n        if (decoded.storage !== undefined && event.created_at > storageAt) storageAt = event.created_at\n        else if (admission?.storage !== undefined) { decoded.storage = admission.storage; decoded.storageAt = admission.storageAt }\n", "", 1],
  ],
}

/**
 * Room authority in links (0.15.0, see EXTRACTION.md "Room authority in
 * links"): a version 5 link names the room's authority as `o` beside a
 * member's own inviter. `RoomInvitation` gains an optional `authority` and
 * the `invitationAuthority` helper; `link.ts` reads and writes version 5.
 * Every link whose inviter is the authority is written byte for byte as
 * before.
 */
const LINK_AUTHORITY_CHANGES = {
  "src/link.ts": [
    [
      " * Exactly one of `invitation` (v2 live rendezvous, v3 stored group, or v5\n * live rendezvous a member made, naming the room's authority) and `secret`\n * (legacy version 1, the room traffic secret itself) is present.",
      " * Exactly one of `invitation` (v2 live rendezvous or v3 stored group) and\n * `secret` (legacy version 1, the room traffic secret itself) is present.",
      1
    ],
    [
      "  v?: 2 | 3 | 5\n",
      "  v?: 2 | 3\n",
      1
    ],
    [
      "\n  /** Version 5: the room's authority, when the link's inviter is not it. */\n  o?: unknown",
      "",
      1
    ],
    [
      " && payload.v !== 3 && payload.v !== 5) throw",
      " && payload.v !== 3) throw",
      1
    ],
    [
      "if (payload.v === 2 || payload.v === 3 || payload.v === 5) {",
      "if (payload.v === 2 || payload.v === 3) {",
      1
    ],
    [
      "\n    if (payload.v === 5) link.invitation.authority = readLinkAuthority(payload.o, link.invitation.inviter)",
      "",
      1
    ],
    [
      "  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined\n",
      "",
      1
    ],
    [
      "{ v: authority ? 5 : link.invitation.persistent ? 3 : 2,",
      "{ v: link.invitation.persistent ? 3 : 2,",
      1
    ],
    [
      " ...(authority ? { o: authority } : {}),",
      "",
      1
    ],
    [
      "  throw new Error('a room link needs an invitation or a secret')\n}\n\nconst HEX64 = /^[0-9a-f]{64}$/i\n\n/**\n * A version 5 link's `o`: 32-byte hex, and not the link's own inviter, since\n * a link whose inviter is the authority is written as version 2. Anything\n * else is a malformed link, refused, so there is one way to write each link.\n */\nfunction readLinkAuthority(raw: unknown, inviter: string): string {\n  if (typeof raw !== 'string' || !HEX64.test(raw)) throw new Error('join URL carries a malformed invitation')\n  const authority = raw.toLowerCase()\n  if (authority === inviter.toLowerCase()) throw new Error('join URL carries a malformed invitation')\n  return authority\n}\n\n/**\n * The authority a link writes as `o`, or undefined for a link whose inviter\n * is the room's authority, which stays version 2 or 3 byte for byte. A\n * member's link only ever asks: a group link that admits by itself is the\n * authority's to make, so naming another authority on one throws.\n */\nfunction writtenLinkAuthority(invitation: RoomInvitation): string | undefined {\n  if (invitation.authority === undefined || invitation.authority.toLowerCase() === invitation.inviter.toLowerCase()) return undefined\n  if (!HEX64.test(invitation.authority)) throw new Error('room authority must be 32-byte hex')\n  if (invitation.persistent) throw new Error('a group link cannot name another authority')\n  return invitation.authority.toLowerCase()\n}\n",
      "  throw new Error('a room link needs an invitation or a secret')\n}\n",
      1
    ]
  ],
  "src/invitation.ts": [
    [
      "\n  /**\n   * The room's authority, when it is not `inviter`: lower-case hex, carried\n   * as `o` by a version 5 link. A member makes one when nobody can answer\n   * the room's own link any more: the member's fresh key is the inviter and\n   * answers requests to join, and this names the key that signs the room's\n   * rekeys, which every member already pinned. Absent from every link whose\n   * inviter is the room's authority. Only the link's maker writes it; a\n   * responder in the link's chain cannot change it.\n   */\n  authority?: string\n}\n\n/**\n * The room's authority for a link: the key a joiner pins to follow rekeys and\n * to prove admission when it asks for an epoch. `authority` when the link\n * names one, else the inviter, as for every link before version 5.\n */\nexport function invitationAuthority(invitation: RoomInvitation): string {\n  return invitation.authority ?? invitation.inviter\n}",
      "\n}",
      1
    ]
  ]
}

// A keeper desk's owner-approved grant (`desk`, `passed`) and the request's
// `createdAt`, reversed before the version 8 owner-approved changes.
const OWNER_APPROVED_DESK_CHANGES = {
  "src/epoch.ts": [
    ["  known?: (participant: string) => boolean\n  /**\n   * Consult `known` on every request, removal or not. For a room whose epoch-0\n   * key went further than its members, such as one that changed to asking\n   * first after a link that carried the key: holding that key proves nothing.\n   */\n  requireKnown?: boolean\n  /** The participants to tell a granted device about, so its own member\n   *  desk knows them too. Asked on every grant. */", "  known?: (participant: string) => boolean\n  /** The participants to tell a granted device about, so its own member\n   *  desk knows them too. Asked on every grant. */", 1],
    ["        else if ((opts.requireKnown || opts.removed().size > 0) && !opts.known?.(request.participant)) refused = 'unknown'", "        else if (opts.removed().size > 0 && !opts.known?.(request.participant)) refused = 'unknown'", 1],
  ],
  "src/invitation.ts": [
    ["import { deriveRoom } from './room.js'\nimport { HISTORY_WINDOW_SECONDS, MAX_EPOCH, MAX_HISTORY_EPOCHS, type LeftEpoch, type RoomEpoch } from './epoch.js'\nimport type { ParticipantIdentity } from './identity.js'\n", "import { deriveRoom } from './room.js'\nimport { MAX_EPOCH, type RoomEpoch } from './epoch.js'\nimport type { ParticipantIdentity } from './identity.js'\n", 1],
    ["  rotatedAt: number\n  /** The inviter answers epoch requests for this room: a member that misses\n   *  a rekey may ask it, and only it, to catch up. Absent, the grant says\n   *  nothing about a desk, as every grant did before. */\n  desk?: 'authority'\n  /** The room's earlier epochs a member still reads, oldest first: each\n   *  after epoch 0 and before `epoch`, listed once, at most\n   *  `MAX_HISTORY_EPOCHS`, and left between `rotatedAt` and the grant and\n   *  within `HISTORY_WINDOW_SECONDS` of it. Writing a grant drops those the\n   *  window no longer covers; reading one refuses a grant that carries one.\n   *  Absent when there are none. */\n  passed?: LeftEpoch[]\n}\n", "  rotatedAt: number\n}\n", 1],
    ["  request: string\n  /** The signed request event's `created_at`. A grant must go out within\n   *  90 seconds of it, so a host that asks somebody knows how long it has.\n   *  `decodeInvitationRequest` always sets it. */\n  createdAt?: number\n  name?: string\n", "  request: string\n  name?: string\n", 1],
    ["    if (!hexEquals(body.device, event.pubkey)) return null\n    const decoded: InvitationRequest = { device: requirePubkey(body.device), request: event.id, createdAt: event.created_at }\n    // Optional, and dropped rather than refused when malformed: a host\n", "    if (!hexEquals(body.device, event.pubkey)) return null\n    const decoded: InvitationRequest = { device: requirePubkey(body.device), request: event.id }\n    // Optional, and dropped rather than refused when malformed: a host\n", 1],
    ["  rotatedAt: number\n  /** Only when the grant names the desk. See `OwnerApprovedRoomEpoch.desk`. */\n  desk?: 'authority'\n  /** Oldest first, and only when there are any. */\n  passed?: ApprovedPassedEpochBody[]\n}\n\n/** A passed epoch as an owner-approved grant carries it. */\ninterface ApprovedPassedEpochBody {\n  epoch: number\n  /** base64url, like `epochSecret`. */\n  secret: string\n  leftAt: number\n}\n", "  rotatedAt: number\n}\n", 1],
    ["\n/** Why these passed epochs cannot ride in a grant made at `at` beside\n *  `epoch`, or undefined when they can. See `OwnerApprovedRoomEpoch.passed`. */\nfunction approvedPassedProblem(passed: readonly LeftEpoch[], epoch: OwnerApprovedRoomEpoch, at: number): string | undefined {\n  if (passed.length > MAX_HISTORY_EPOCHS) return `a grant carries at most ${MAX_HISTORY_EPOCHS} passed epochs`\n  const seen = new Set<number>()\n  for (const e of passed) {\n    if (!Number.isSafeInteger(e.epoch) || e.epoch < 1 || e.epoch >= epoch.epoch) return 'a passed epoch comes after epoch 0 and before the one granted'\n    if (seen.has(e.epoch)) return 'a passed epoch is listed once'\n    seen.add(e.epoch)\n    if (!(e.secret instanceof Uint8Array) || e.secret.length !== 32) return 'a passed epoch secret must be 32 bytes'\n    if (!Number.isSafeInteger(e.leftAt) || e.leftAt < epoch.rotatedAt || e.leftAt > at) return 'a passed epoch was left between rotatedAt and the grant'\n    if (e.leftAt < at - HISTORY_WINDOW_SECONDS) return 'a passed epoch is outside the history window'\n  }\n  return undefined\n}\n\n/** A grant's passed epochs in the form the encoder writes, or null. */\nfunction readApprovedPassed(raw: unknown): LeftEpoch[] | null {\n  if (!Array.isArray(raw) || raw.length > MAX_HISTORY_EPOCHS) return null\n  const out: LeftEpoch[] = []\n  for (const entry of raw) {\n    if (typeof entry !== 'object' || entry === null) return null\n    const { epoch, secret, leftAt } = entry as Partial<ApprovedPassedEpochBody>\n    if (typeof epoch !== 'number' || typeof secret !== 'string' || typeof leftAt !== 'number') return null\n    out.push({ epoch, secret: base64urlnopad.decode(secret), leftAt })\n  }\n  return out.sort((a, b) => a.epoch - b.epoch)\n}\n\n/** Encrypt a room secret only to the requester and authenticate its signer\n", "\n/** Encrypt a room secret only to the requester and authenticate its signer\n", 1],
    ["    if (!hexEquals(opts.invitation.ownerApprovedRoom, roomId)) throw new Error('owner-approved invitation names another room')\n    const desk = current.desk\n    if (desk !== undefined && desk !== 'authority') throw new Error('the only desk an owner-approved grant names is the authority')\n    if (current.passed !== undefined && !Array.isArray(current.passed)) throw new Error('passed epochs must be a list')\n    // A host holds its epochs while time moves on. One the window no longer\n    // covers is dropped rather than refused: a serving host that throws here\n    // stops answering for good.\n    const passed = (current.passed ?? [])\n      .filter((e) => !(Number.isSafeInteger(e.leftAt) && e.leftAt < opts.now - HISTORY_WINDOW_SECONDS))\n      .sort((a, b) => a.epoch - b.epoch)\n    const problem = approvedPassedProblem(passed, current, opts.now)\n    if (problem) throw new Error(problem)\n    body = {\n", "    if (!hexEquals(opts.invitation.ownerApprovedRoom, roomId)) throw new Error('owner-approved invitation names another room')\n    body = {\n", 1],
    ["      epochSecret: base64urlnopad.encode(current.secret), rotatedAt: current.rotatedAt,\n      ...(desk ? { desk } : {}),\n      ...(passed.length > 0 ? { passed: passed.map((e) => ({ epoch: e.epoch, secret: base64urlnopad.encode(e.secret), leftAt: e.leftAt })) } : {}),\n    }\n", "      epochSecret: base64urlnopad.encode(current.secret), rotatedAt: current.rotatedAt,\n    }\n", 1],
    ["        typeof body.epochSecret !== 'string' || typeof body.rotatedAt !== 'number') return null\n    const epoch: OwnerApprovedRoomEpoch = { epoch: body.epoch, secret: base64urlnopad.decode(body.epochSecret), rotatedAt: body.rotatedAt }\n    if (!validApprovedEpoch(epoch, secret, event.created_at)) return null\n    // A desk this reader does not know is no desk it can use, as before.\n    if (body.desk === 'authority') epoch.desk = 'authority'\n    if (body.passed !== undefined) {\n      const passed = readApprovedPassed(body.passed)\n      if (passed === null || approvedPassedProblem(passed, epoch, event.created_at)) return null\n      if (passed.length > 0) epoch.passed = passed\n    }\n    return { secret, epoch }\n  } catch {\n", "        typeof body.epochSecret !== 'string' || typeof body.rotatedAt !== 'number') return null\n    const epoch = { epoch: body.epoch, secret: base64urlnopad.decode(body.epochSecret), rotatedAt: body.rotatedAt }\n    return validApprovedEpoch(epoch, secret, event.created_at) ? { secret, epoch } : null\n  } catch {\n", 1],
  ],
}

// Version 8 owner-approved links, reversed before the earlier invitation changes.
const OWNER_APPROVED_INVITATION_CHANGES = {
  "src/invitation.ts": [
    ["import { deriveRoom } from './room.js'\nimport { MAX_EPOCH, type RoomEpoch } from './epoch.js'\nimport type { ParticipantIdentity } from './identity.js'\n", "import { deriveRoom } from './room.js'\nimport type { ParticipantIdentity } from './identity.js'\n", 1],
    ["const INVITATION_REQUEST_KEY_INFO = 'kithmoot/v2/invitation-request-key'\nconst OWNER_INVITATION_ID_INFO = 'kithmoot/v8/invitation-id'\nconst OWNER_INVITATION_REQUEST_KEY_INFO = 'kithmoot/v8/invitation-request-key'\nconst INVITATION_ACCOUNT_PROOF = 'kithmoot/v2/invitation-account-proof'\n", "const INVITATION_REQUEST_KEY_INFO = 'kithmoot/v2/invitation-request-key'\nconst INVITATION_ACCOUNT_PROOF = 'kithmoot/v2/invitation-account-proof'\n", 1],
    ["  persistent?: true\n  /** Version 8 link naming the existing room whose key was changed.\n   * Only its pinned owner may approve requests. */\n  ownerApprovedRoom?: string\n  /**\n", "  persistent?: true\n  /**\n", 1],
    ["\nexport interface OwnerApprovedRoomEpoch extends RoomEpoch {\n  /** When the room left the legacy key, for readers retaining old history. */\n  rotatedAt: number\n}\n\nexport interface OwnerApprovedRoomAdmission {\n  /** The original secret still identifies the room and its earlier history. */\n  secret: Uint8Array\n  epoch: OwnerApprovedRoomEpoch\n}\n\nfunction require32(bytes: Uint8Array, what: string): void {\n", "\nfunction require32(bytes: Uint8Array, what: string): void {\n", 1],
    ["  require32(invitation.bearer, 'invitation bearer')\n  const room = invitation.ownerApprovedRoom\n  if (room !== undefined && (invitation.persistent || invitation.authority !== undefined)) {\n    throw new Error('an owner-approved invitation must name its own room authority')\n  }\n  const salt = room === undefined ? undefined : hexToBytes(requireHex32(room, 'room id'))\n  const bytes = hkdf(sha256, invitation.bearer, salt, room === undefined ? INVITATION_ID_INFO : OWNER_INVITATION_ID_INFO, 32)\n  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')\n", "  require32(invitation.bearer, 'invitation bearer')\n  const bytes = hkdf(sha256, invitation.bearer, undefined, INVITATION_ID_INFO, 32)\n  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')\n", 1],
    ["function requestKey(invitation: RoomInvitation): Uint8Array {\n  const room = invitation.ownerApprovedRoom\n  const salt = room === undefined ? undefined : hexToBytes(requireHex32(room, 'room id'))\n  return hkdf(sha256, invitation.bearer, salt, room === undefined ? INVITATION_REQUEST_KEY_INFO : OWNER_INVITATION_REQUEST_KEY_INFO, 32)\n}\n", "function requestKey(invitation: RoomInvitation): Uint8Array {\n  return hkdf(sha256, invitation.bearer, undefined, INVITATION_REQUEST_KEY_INFO, 32)\n}\n", 1],
    ["\ninterface OwnerApprovedGrantBody {\n  v: 3\n  request: string\n  secret: string\n  epoch: number\n  epochSecret: string\n  rotatedAt: number\n}\n\nexport interface EncodeInvitationGrantOptions {\n", "\nexport interface EncodeInvitationGrantOptions {\n", 1],
    ["  epoch?: number\n  /** A fresh epoch held by the root of an owner-approved invitation. */\n  approvedEpoch?: OwnerApprovedRoomEpoch\n}\n\nfunction validApprovedEpoch(epoch: OwnerApprovedRoomEpoch, original: Uint8Array, at: number): boolean {\n  return Number.isSafeInteger(epoch.epoch) && epoch.epoch > 0 && epoch.epoch <= MAX_EPOCH &&\n    Number.isSafeInteger(epoch.rotatedAt) && epoch.rotatedAt > 0 && epoch.rotatedAt <= at &&\n    epoch.secret.length === 32 && !hexEquals(bytesToHex(epoch.secret), bytesToHex(original))\n}\n", "  epoch?: number\n}\n", 1],
    ["  if (!/^[0-9a-f]{64}$/i.test(opts.request)) throw new Error('request id must be 32-byte hex')\n  const request = normaliseHex(opts.request)\n  const secret = base64urlnopad.encode(opts.roomSecret)\n  let body: InvitationGrantBody | OwnerApprovedGrantBody\n  if (opts.invitation.ownerApprovedRoom !== undefined) {\n    const current = opts.approvedEpoch\n    if (chain.length || opts.epoch !== undefined || !current || !validApprovedEpoch(current, opts.roomSecret, opts.now)) {\n      throw new Error('owner-approved admission requires the root and a fresh epoch')\n    }\n    if (!hexEquals(opts.invitation.ownerApprovedRoom, roomId)) throw new Error('owner-approved invitation names another room')\n    body = {\n      v: 3, request, secret, epoch: current.epoch,\n      epochSecret: base64urlnopad.encode(current.secret), rotatedAt: current.rotatedAt,\n    }\n  } else {\n    if (opts.approvedEpoch) throw new Error('a fresh epoch requires an owner-approved invitation')\n    const ownExpiry = chain.length === 0\n      ? Number.POSITIVE_INFINITY\n      : Math.min(...chain.map((cert) => cert.expiresAt))\n    const expiresAt = Math.min(\n      ownExpiry,\n      opts.now + (opts.delegationTtlSeconds ?? INVITATION_DELEGATION_TTL_SECONDS),\n    )\n    const next = issueInvitationDelegation(opts.invitation, roomId, opts.inviterSk, requester, expiresAt)\n    body = {\n      v: 2, request, secret, delegation: [...chain, next],\n      ...(opts.epoch !== undefined && Number.isSafeInteger(opts.epoch) && opts.epoch >= 0 ? { epoch: opts.epoch } : {}),\n    }\n  }\n", "  if (!/^[0-9a-f]{64}$/i.test(opts.request)) throw new Error('request id must be 32-byte hex')\n  const ownExpiry = chain.length === 0\n    ? Number.POSITIVE_INFINITY\n    : Math.min(...chain.map((cert) => cert.expiresAt))\n  const expiresAt = Math.min(\n    ownExpiry,\n    opts.now + (opts.delegationTtlSeconds ?? INVITATION_DELEGATION_TTL_SECONDS),\n  )\n  const next = issueInvitationDelegation(opts.invitation, roomId, opts.inviterSk, requester, expiresAt)\n  const body: InvitationGrantBody = {\n    v: 2,\n    request: normaliseHex(opts.request),\n    secret: base64urlnopad.encode(opts.roomSecret),\n    delegation: [...chain, next],\n    ...(opts.epoch !== undefined && Number.isSafeInteger(opts.epoch) && opts.epoch >= 0 ? { epoch: opts.epoch } : {}),\n  }\n", 1],
    ["\nfunction openInvitationGrant(event: Event, opts: DecodeInvitationGrantOptions): {\n  body: Record<string, unknown>; requester: string; secret: Uint8Array\n} | null {\n  if (event.kind !== KINDS.INVITATION_GRANT || !verifyEventUncached(event)) return null\n  if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? INVITATION_MAX_AGE_SECONDS)) return null\n  if (event.tags.find((t) => t[0] === 'd')?.[1] !== deriveInvitationId(opts.invitation)) return null\n  const requester = getPublicKey(opts.requesterSk)\n  const addressed = event.tags.find((t) => t[0] === 'p')?.[1]\n  if (addressed === undefined || !hexEquals(addressed, requester)) return null\n  const conversationKey = nip44.v2.utils.getConversationKey(opts.requesterSk, event.pubkey)\n  const body = JSON.parse(nip44.v2.decrypt(event.content, conversationKey)) as Record<string, unknown>\n  if (typeof body.request !== 'string' || !hexEquals(body.request, opts.request) || typeof body.secret !== 'string') return null\n  const secret = base64urlnopad.decode(body.secret)\n  if (secret.length !== 32) return null\n  return { body, requester, secret }\n}\n\n/**\n", "\n/**\n", 1],
    ["  try {\n    if (opts.invitation.ownerApprovedRoom !== undefined) return null\n    const opened = openInvitationGrant(event, opts)\n    if (!opened) return null\n    const { body, requester, secret } = opened\n    if (body.v !== 2) return null\n    if (!Array.isArray(body.delegation) || body.delegation.length === 0) return null\n", "  try {\n    if (event.kind !== KINDS.INVITATION_GRANT) return null\n    if (!verifyEventUncached(event)) return null\n    if (Math.abs(opts.now - event.created_at) > (opts.maxAgeSeconds ?? INVITATION_MAX_AGE_SECONDS)) return null\n    if (event.tags.find((t) => t[0] === 'd')?.[1] !== deriveInvitationId(opts.invitation)) return null\n    const requester = getPublicKey(opts.requesterSk)\n    const addressed = event.tags.find((t) => t[0] === 'p')?.[1]\n    if (addressed === undefined || !hexEquals(addressed, requester)) return null\n\n    const conversationKey = nip44.v2.utils.getConversationKey(opts.requesterSk, event.pubkey)\n    const body = JSON.parse(nip44.v2.decrypt(event.content, conversationKey)) as Partial<InvitationGrantBody>\n    if (body.v !== 2 || typeof body.request !== 'string' || !hexEquals(body.request, opts.request)) return null\n    if (typeof body.secret !== 'string') return null\n    const secret = base64urlnopad.decode(body.secret)\n    if (secret.length !== 32) return null\n    if (!Array.isArray(body.delegation) || body.delegation.length === 0) return null\n", 1],
    ["    }\n    if (typeof body.epoch === 'number' && Number.isSafeInteger(body.epoch) && body.epoch >= 0) admission.epoch = body.epoch\n    return admission\n  } catch {\n    return null\n  }\n}\n\n/** Read a fresh key sent directly by the owner pinned in the link. */\nexport function decodeOwnerApprovedRoomAdmissionGrant(\n  event: Event,\n  opts: DecodeInvitationGrantOptions,\n): OwnerApprovedRoomAdmission | null {\n  try {\n    const room = opts.invitation.ownerApprovedRoom\n    if (room === undefined || !hexEquals(event.pubkey, opts.invitation.inviter)) return null\n    const opened = openInvitationGrant(event, opts)\n    if (!opened) return null\n    const { body, secret } = opened\n    if (body.v !== 3 || !hexEquals(deriveRoom(secret).roomId, room) ||\n        body.delegation !== undefined || typeof body.epoch !== 'number' ||\n        typeof body.epochSecret !== 'string' || typeof body.rotatedAt !== 'number') return null\n    const epoch = { epoch: body.epoch, secret: base64urlnopad.decode(body.epochSecret), rotatedAt: body.rotatedAt }\n    return validApprovedEpoch(epoch, secret, event.created_at) ? { secret, epoch } : null\n  } catch {\n", "    }\n    if (Number.isSafeInteger(body.epoch) && (body.epoch as number) >= 0) admission.epoch = body.epoch\n    return admission\n  } catch {\n", 1],
    ["  epoch?: () => number\n  /** Current key for an existing room after rotation. Requires explicit\n   * approval and the root invitation key. */\n  approvedEpoch?: () => OwnerApprovedRoomEpoch\n  /**\n", "  epoch?: () => number\n  /**\n", 1],
    ["  const delegation = opts.delegation ?? []\n  const room = opts.invitation.ownerApprovedRoom\n  if (room !== undefined && (!opts.admit || !opts.approvedEpoch || opts.epoch || delegation.length)) {\n    throw new Error('serving a rotated room key requires the owner and explicit approval')\n  }\n  if (room !== undefined && !hexEquals(deriveRoom(opts.roomSecret).roomId, room)) throw new Error('owner-approved invitation names another room')\n  if (room === undefined && opts.approvedEpoch) throw new Error('a fresh epoch requires an owner-approved invitation')\n  const authority = verifyInvitationDelegation(opts.invitation, delegation, now())\n", "  const delegation = opts.delegation ?? []\n  const authority = verifyInvitationDelegation(opts.invitation, delegation, now())\n", 1],
    ["            ...(opts.epoch ? { epoch: opts.epoch() } : {}),\n            ...(opts.approvedEpoch ? { approvedEpoch: opts.approvedEpoch() } : {}),\n          })\n", "            ...(opts.epoch ? { epoch: opts.epoch() } : {}),\n          })\n", 1],
    ["export function requestRoomAdmissionCapability(opts: RequestRoomAdmissionOptions): Promise<RoomAdmission> {\n  if (opts.invitation.ownerApprovedRoom !== undefined) return Promise.reject(new Error('this room requires owner-approved admission'))\n  return requestInvitationGrant(opts, (event, keys) => {\n    const admission = decodeRoomAdmissionGrant(event, keys)\n    if (!admission) return null\n    // The delegate retains its own key when the request erases its copy.\n    return { ...admission, delegate: { ...admission.delegate, delegateSk: admission.delegate.delegateSk.slice() } }\n  })\n}\n\nexport function requestOwnerApprovedRoomAdmission(opts: RequestRoomAdmissionOptions): Promise<OwnerApprovedRoomAdmission> {\n  if (opts.invitation.ownerApprovedRoom === undefined) return Promise.reject(new Error('this link does not request owner approval'))\n  return requestInvitationGrant(opts, decodeOwnerApprovedRoomAdmissionGrant)\n}\n\nfunction requestInvitationGrant<T>(\n  opts: RequestRoomAdmissionOptions,\n  decode: (event: Event, options: DecodeInvitationGrantOptions) => T | null,\n): Promise<T> {\n  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))\n  return new Promise<T>((resolve, reject) => {\n    let settled = false\n", "export function requestRoomAdmissionCapability(opts: RequestRoomAdmissionOptions): Promise<RoomAdmission> {\n  const now = opts.now ?? (() => Math.floor(Date.now() / 1000))\n  return new Promise<RoomAdmission>((resolve, reject) => {\n    let settled = false\n", 1],
    ["        if (declined) { finish(() => reject(new InvitationDeclinedError())); return }\n        const admission = decode(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })\n        if (admission !== null) finish(() => resolve(admission))\n      })\n", "        if (declined) { finish(() => reject(new InvitationDeclinedError())); return }\n        const admission = decodeRoomAdmissionGrant(event, { invitation: opts.invitation, requesterSk: ownedKey!, request: request.id, now: now() })\n        if (admission) {\n          // The delegation owns its responder key after admission. Erasing\n          // our exchange key must not erase that independently retained key.\n          const retained = { ...admission, delegate: { ...admission.delegate, delegateSk: admission.delegate.delegateSk.slice() } }\n          finish(() => resolve(retained))\n        }\n      })\n", 1],
    ["  \"kithmoot/v2/invitation-request-key\",\n  \"kithmoot/v8/invitation-id\",\n  \"kithmoot/v8/invitation-request-key\",\n] as const\n", "  \"kithmoot/v2/invitation-request-key\",\n] as const\n", 1],
  ],
  "src/link.ts": [
    [" *\n * Exactly one of `invitation` (live, stored, delegated or owner-approved)\n * and `secret` (legacy version 1, the room traffic secret) is present.\n */\nexport interface RoomLink {\n  /** Live or stored invitation. */\n  invitation?: RoomInvitation\n", " *\n * Exactly one of `invitation` (v2 live rendezvous, v3 stored group, or v5\n * live rendezvous a member made, naming the room's authority) and `secret`\n * (legacy version 1, the room traffic secret itself) is present.\n */\nexport interface RoomLink {\n  /** V2 meeting invitation or v3 persistent group invitation. */\n  invitation?: RoomInvitation\n", 1],
    ["interface RoomLinkPayload {\n  v?: 2 | 3 | 5 | 8\n  s?: string\n", "interface RoomLinkPayload {\n  v?: 2 | 3 | 5\n  s?: string\n", 1],
    ["  o?: unknown\n  /** Version 8: the room id given access under the fresh key. */\n  m?: unknown\n  r?: unknown\n", "  o?: unknown\n  r?: unknown\n", 1],
    ["  if (typeof payload !== 'object' || payload === null) throw new Error('join URL fragment is not valid')\n  if (payload.v !== undefined && payload.v !== 2 && payload.v !== 3 && payload.v !== 5 && payload.v !== 8) {\n    throw new Error('join URL uses an unsupported version')\n  }\n  if (payload.v === 8 && (typeof payload.m !== 'string' || !HEX64.test(payload.m) ||\n      payload.s !== undefined || payload.o !== undefined || payload.c !== undefined)) {\n    throw new Error('join URL carries a malformed owner-approved invitation')\n  }\n  assertNetworkHintBounds(payload.r, payload.i)\n", "  if (typeof payload !== 'object' || payload === null) throw new Error('join URL fragment is not valid')\n  if (payload.v !== undefined && payload.v !== 2 && payload.v !== 3 && payload.v !== 5) throw new Error('join URL uses an unsupported version')\n  assertNetworkHintBounds(payload.r, payload.i)\n", 1],
    ["\n  if (payload.v === 2 || payload.v === 3 || payload.v === 5 || payload.v === 8) {\n    if (typeof payload.j !== 'string' || typeof payload.h !== 'string') {\n", "\n  if (payload.v === 2 || payload.v === 3 || payload.v === 5) {\n    if (typeof payload.j !== 'string' || typeof payload.h !== 'string') {\n", 1],
    ["    if (payload.v === 5) link.invitation.authority = readLinkAuthority(payload.o, link.invitation.inviter)\n    if (payload.v === 8) link.invitation.ownerApprovedRoom = (payload.m as string).toLowerCase()\n    return link\n", "    if (payload.v === 5) link.invitation.authority = readLinkAuthority(payload.o, link.invitation.inviter)\n    return link\n", 1],
    ["  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined\n  const ownerApprovedRoom = link.invitation?.ownerApprovedRoom\n  if (ownerApprovedRoom !== undefined && (!HEX64.test(ownerApprovedRoom) || link.invitation?.authority !== undefined ||\n      link.invitation?.persistent || link.secret || link.pairingCode)) {\n    throw new Error('join URL carries a malformed owner-approved invitation')\n  }\n  const payload: RoomLinkPayload & { r: string[]; i: string[] } = link.invitation\n    ? {\n        v: ownerApprovedRoom !== undefined ? 8 : authority ? 5 : link.invitation.persistent ? 3 : 2,\n        j: base64urlnopad.encode(link.invitation.bearer), h: link.invitation.inviter,\n        ...(authority ? { o: authority } : {}),\n        ...(ownerApprovedRoom !== undefined ? { m: ownerApprovedRoom.toLowerCase() } : {}),\n        r: relays, i: iceUrls,\n      }\n    : { s: base64urlnopad.encode(link.secret ?? invalid()), r: relays, i: iceUrls }\n", "  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined\n  const payload: RoomLinkPayload & { r: string[]; i: string[] } = link.invitation\n    ? { v: authority ? 5 : link.invitation.persistent ? 3 : 2, j: base64urlnopad.encode(link.invitation.bearer), h: link.invitation.inviter, ...(authority ? { o: authority } : {}), r: relays, i: iceUrls }\n    : { s: base64urlnopad.encode(link.secret ?? invalid()), r: relays, i: iceUrls }\n", 1],
  ],
}

/** Reverse the Tor-only link policy before comparing the older link changes. */
const TOR_LINK_CHANGES = [
  ["import type { RoomPolicy } from './types.js'\nimport { assertNetworkHintBounds, MAX_RELAY_HINTS, safeIceUrls, safeRelayUrls } from './network-hints.js'\nimport { assertTorRoomTransport, normaliseTorRelayUrl } from './tor-relays.js'\n\n", "import type { RoomPolicy } from './types.js'\nimport { assertNetworkHintBounds, safeIceUrls, safeRelayUrls } from './network-hints.js'\n\n", 1],
  ["\n/** Tor links use the ordinary envelope with an explicitly selected onion route. */\nexport interface RoomLinkOptions { profile?: 'direct' | 'tor' }\n\nfunction linkHints(relays: unknown, ice: unknown, options?: RoomLinkOptions): Pick<RoomLink, 'relays' | 'iceUrls'> {\n  assertNetworkHintBounds(relays, ice)\n  if (options?.profile !== 'tor') return { relays: safeRelayUrls(relays), iceUrls: safeIceUrls(ice) }\n  if (!Array.isArray(relays) || relays.some(url => typeof url !== 'string')) throw new Error('Tor-only room relay hints are invalid')\n  if (ice !== undefined && (!Array.isArray(ice) || ice.length !== 0)) {\n    throw new Error('Tor-only mode disables direct media, STUN and TURN')\n  }\n  return { relays: assertTorRoomTransport(relays, []), iceUrls: [] }\n}\n\nfunction hasOnlyOnionRelays(relays: unknown): boolean {\n  return Array.isArray(relays) && relays.length > 0 && relays.length <= MAX_RELAY_HINTS &&\n    relays.every(relay => {\n      if (typeof relay !== 'string') return false\n      try { return Boolean(normaliseTorRelayUrl(relay)) } catch { return false }\n    })\n}\n\n/**\n", "\n/**\n", 1],
  [" */\nexport function parseRoomLink(url: string, options?: RoomLinkOptions): RoomLink {\n  const hash = new URL(url).hash.slice(1)\n", " */\nexport function parseRoomLink(url: string): RoomLink {\n  const hash = new URL(url).hash.slice(1)\n", 1],
  ["  }\n  if (options?.profile !== 'tor' && hasOnlyOnionRelays(payload.r)) {\n    throw new Error('Open this invitation in a Tor-only room.')\n  }\n  const link: RoomLink = linkHints(payload.r, payload.i, options)\n  const policy = parseRoomPolicy(payload.a)\n", "  }\n  assertNetworkHintBounds(payload.r, payload.i)\n\n  const link: RoomLink = {\n    relays: safeRelayUrls(payload.r),\n    iceUrls: safeIceUrls(payload.i),\n  }\n  const policy = parseRoomPolicy(payload.a)\n", 1],
  ["/** Write a room link, in the same envelope the app writes. */\nexport function encodeRoomLink(base: string, link: RoomLink, options?: RoomLinkOptions): string {\n  const { relays, iceUrls } = linkHints(link.relays, link.iceUrls, options)\n  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined\n", "/** Write a room link, in the same envelope the app writes. */\nexport function encodeRoomLink(base: string, link: RoomLink): string {\n  assertNetworkHintBounds(link.relays, link.iceUrls)\n  const relays = safeRelayUrls(link.relays)\n  const iceUrls = safeIceUrls(link.iceUrls)\n  const authority = link.invitation ? writtenLinkAuthority(link.invitation) : undefined\n", 1],
]

function checkWholeFileWithDeclaredChanges(kitPath, changes, importRewrites) {
  let text = readKit(kitPath)
  if (kitPath === 'src/epoch.ts') {
    // Explicit type-only broadening for rolling node expiry. Reverse exactly
    // five existing option fields and its one import before older declared
    // conference changes are compared. The event bodies remain unchanged.
    const field = 'expiresAt?: ExpirationDeadline'
    if (text.split(field).length - 1 !== 5 || text.split("import type { ExpirationDeadline } from './expiration.js'\n").length - 1 !== 1) {
      failures++; console.error('FAIL: rolling expiration declaration count changed'); return
    }
    text = text.split(field).join('expiresAt?: number').replace("import type { ExpirationDeadline } from './expiration.js'\n", '')
  }
  for (const [kit, source, count] of changes) {
    const found = text.split(kit).length - 1
    if (found !== count) {
      failures += 1
      console.error(`FAIL (declared change): ${kitPath} carries ${found} (not ${count}) of ${JSON.stringify(kit.trim().split('\n')[0].slice(0, 60))}... - update diff-source.mjs or restore it`)
      return
    }
    text = text.split(kit).join(source)
  }
  for (const [from, to] of importRewrites) text = text.split(from).join(to)
  const sourceText = readAtCommit(kitPath)
  if (text !== sourceText) {
    failures += 1
    console.error(`FAIL (whole file, minus declared changes): ${kitPath} differs from ${kitPath}@${sourceCommit} beyond the declared import rewrites and declared changes`)
    printFirstDiffLine(text, sourceText, kitPath)
  } else {
    console.log(`ok   (whole file, minus ${changes.length} declared changes): ${kitPath} == ${kitPath}@${sourceCommit}`)
  }
}

for (const f of ['invitation.ts', 'persistent-invitation.ts', 'epoch.ts']) {
  checkWholeFileWithDeclaredChanges(`src/${f}`, [...(PQ_SEAL_CHANGES[`src/${f}`] ?? []), ...(OWNER_APPROVED_DESK_CHANGES[`src/${f}`] ?? []), ...(OWNER_APPROVED_INVITATION_CHANGES[`src/${f}`] ?? []), ...(LINK_AUTHORITY_CHANGES[`src/${f}`] ?? []), ...(EVIDENCE_CARRIER_CHANGES[`src/${f}`] ?? []), ...(STORAGE_CHANGES[`src/${f}`] ?? []), ...(HOST_ONE_TIME_SENDER_CHANGES[`src/${f}`] ?? []), ...(ONE_TIME_SENDER_CHANGES[`src/${f}`] ?? []), ...(INVITATION_RETRY_CHANGES[`src/${f}`] ?? []), ...(QUIET_REPLY_CHANGES[`src/${f}`] ?? []), ...(INVITATION_DECLINE_CHANGES[`src/${f}`] ?? []), ...(INVITATION_ACCOUNT_CHANGES[`src/${f}`] ?? []), ...(GRANT_PUBLICATION_CHANGES[`src/${f}`] ?? []), ...(DESTRUCT_CHANGES[`src/${f}`] ?? []), ...(SCHEDULE_CHANGES[`src/${f}`] ?? []), ...(SEAL_CHANGES[`src/${f}`] ?? []), ...(KNOWN_MEMBERS_CHANGES[`src/${f}`] ?? []), ...(MEMBER_EPOCH_CHANGES[`src/${f}`] ?? []), ...(ROOM_RELAY_CHANGES[`src/${f}`] ?? []), ...CONFERENCE_CHANGES[`src/${f}`]], [["from './transport.js'", "from './relay-pool.js'"]])
}
checkWholeFileWithDeclaredChanges('src/link.ts', [...TOR_LINK_CHANGES, ...OWNER_APPROVED_INVITATION_CHANGES['src/link.ts'], ...LINK_AUTHORITY_CHANGES['src/link.ts']], [])
checkWholeFile('test/sim-relay.ts', 'test/sim-relay.ts', [["from '../src/transport.js'", "from '../src/relay-pool.js'"]])

// --- Subsetted / extracted modules: exact reconstruction ---

checkExact('src/kinds.ts', 'src/kinds.ts', {
  bodyStart: 'export const KINDS = {\n',
  bodyEnd: '\n} as const',
  separator: '\n',
  chunks: [
    "  /** Device credential. Signed by the participant key; never published to a\n   *  relay - it travels inside the encrypted roster, so relays never see the\n   *  participant pubkey. */\n  CREDENTIAL: 20460,",
    "  /** Chat message, encrypted to the room key and published once, exactly\n   *  like the roster. Unlike the roster this is a DURABLE kind (regular\n   *  event range, not ephemeral) - chat history is the point, so it must\n   *  survive a relay restart and be there for late joiners. */\n  CHAT: 1460,",
    "  /** A prospective member proving possession of a room invitation.\n   *\n   * Ephemeral deliberately: it is a live rendezvous with an inviter, not a\n   * request a relay should retain. The public `d` tag is derived from the\n   * bearer capability; the request body is encrypted under a separate key\n   * derived from that capability. */\n  INVITATION_REQUEST: 20466,",
    "  /** A delegated responder's encrypted response carrying the room traffic\n   * secret and its root-authenticated, room-bound delegation chain. Addressed\n   * to the requester's one-use pubkey; knowing the bearer does not let\n   * somebody nominate a responder or substitute a room. Ephemeral for the\n   * same reason as the request. */\n  INVITATION_GRANT: 20467,",
    "  /** A durable, creator-authenticated tombstone for one invitation.\n   *\n   * Unlike the live request/grant exchange this MUST be a regular stored\n   * event: a delegated responder that was offline when the creator rotated\n   * the link has to learn that fact before it starts answering the old link\n   * again. The invitation id is unique, so one valid retirement is final. */\n  INVITATION_RETIREMENT: 1461,",
    "  /** A persistent group's invitation, signed by the pinned inviter and\n   * encrypted under a separate bearer-derived key. Regular stored event:\n   * newcomers can enter with every member offline. Contains epoch 0 only;\n   * it never grants authority to rekey or bypass a later removal. */\n  GROUP_INVITATION: 1463,",
    "  /** A room moving to a new epoch: a fresh traffic secret, sealed per\n   * remaining device, with the participants removed at this step named.\n   *\n   * Durable, and addressed by the public room id, so a client can find the\n   * room's current epoch from the id alone and know it is behind before it\n   * says anything under a key that is dead. The body is encrypted to the\n   * previous epoch's key, so a relay sees the room id, the epoch number,\n   * the authority's pubkey and a size, and nothing about who was kept or\n   * removed. Signed only by the room's authority, the root inviter pinned\n   * in the link. See `epoch.ts`. */\n  ROOM_REKEY: 1462,",
    "  /** A member that missed a rekey - it was offline, or it is arriving now -\n   * asking the authority for the current epoch, proving which participant it\n   * speaks for with its device credential. Encrypted to the authority and\n   * ephemeral: it is a live handshake, not a record. */\n  EPOCH_REQUEST: 20468,",
    "  /** The authority's answer, sealed to the asking device: the current epoch's\n   * secret and the removed set, or a refusal. Ephemeral for the same reason. */\n  EPOCH_GRANT: 20469,",
  ],
})

checkExact('src/types.ts', 'src/types.ts', {
  bodyStart: 'need it. */\n\n',
  chunks: [
    "/** A device credential is an ordinary signed Nostr event, never published bare. */\nexport type DeviceCredential = Event",
    "/** Kindred tiers, closest first: family, mutual verified bond, one-way\n *  recognition, no requirement at all. */\nexport type AccessTier = 'open' | 'ken' | 'kith' | 'kin'",
    "/** What a room requires of its agents. `owned-by-members`: an agent is\n *  admitted to the roster only with a verified ownership proof from a\n *  participant who is in the room. See `AgentOwnership`. */\nexport type AgentRule = 'owned-by-members'",
    "/** A room's admission rule. `admitted` lists the issuer pubkeys the room\n *  trusts to vouch for guests; irrelevant when `tier` is `open`. `agents`\n *  is a separate rule about what an agent has to show; absent means\n *  nothing, which is how every room worked before it existed. */\nexport interface RoomPolicy {\n  tier: AccessTier\n  admitted?: string[]\n  agents?: AgentRule\n  /** When present, the only participants admitted, whatever the tier\n   *  says. A direct message is a room whose policy lists two. See\n   *  `docs/messages.md`. */\n  members?: string[]\n  /** A quiet room: its chat rides the kind 1059 firehose as dead drops to\n   *  keys derived from the epoch key, on a cadence, so a relay cannot tell\n   *  whether anything was said, by whom, or when. Only with `members`,\n   *  because everybody derives every member's keys. Rides here so that\n   *  everyone who joins agrees on how the room talks, exactly as they\n   *  agree on who may enter. See `quiet.ts`. */\n  quiet?: true\n}",
    "/**\n * A signed claim that `issuer` recognises `participant` at `tier` in `room`,\n * until `expiresAt`. Never issued for `open`, since open needs no proof.\n *\n * `room` is what stops a proof being a bearer token: without it, one proof\n * admits its holder to every room that happens to trust the same issuer, and\n * an issuer who vouched for a guest at one moot has not vouched for them at\n * all of them. The cost of that binding is stated plainly: a kindred proof is\n * a room grant here, not a portable statement about a relationship, so an\n * issuer mints one per room. In this protocol the party who vouches is the\n * party who sent the join link, so it already knows the room id.\n */\nexport type KindredProof = {\n  tier: Exclude<AccessTier, 'open'>\n  participant: string\n  issuer: string\n  /** The room id this proof is valid in. */\n  room: string\n  /** 32 random bytes, hex, unique to this proof. Signed over, so two proofs\n   *  on identical terms are still distinguishable - which is what a revocation\n   *  list, or an audit, needs to name one of them. */\n  nonce: string\n  sig: string\n  expiresAt: number\n}",
  ],
})

checkExact('src/access.ts', 'src/access.ts', {
  bodyStart: "import type { KindredProof, RoomPolicy } from './types.js'\n\n",
  chunks: [
    "/** Closest first, matching the canonical order in the kindred primitive. */\nconst TIER_RANK: Record<string, number | undefined> = { kin: 3, kith: 2, ken: 1, open: 0 }",
    "/**\n * The exact bytes a kindred proof signs over. Every field that changes the\n * proof's meaning is in here, so tampering with any one of them - tier,\n * subject, room, nonce or expiry - invalidates the signature.\n *\n * `room` and `nonce` are covered deliberately: see `KindredProof`. A proof\n * signed by an implementation that omits them reconstructs a different message\n * and fails the signature check, which is the right way round - an older proof\n * is refused rather than silently admitted somewhere it was never meant to go.\n */\nfunction canonicalMessage(\n  tier: KindredProof['tier'],\n  participant: string,\n  room: string,\n  nonce: string,\n  expiresAt: number,\n): Uint8Array {\n  return sha256(\n    new TextEncoder().encode(`kithmoot/v1/kindred:${tier}:${participant}:${room}:${nonce}:${expiresAt}`),\n  )\n}",
    "export interface IssueKindredProofOptions {\n  /** The issuer's secret key. */\n  hostSk: Uint8Array\n  participant: string\n  tier: KindredProof['tier']\n  /** The room this proof admits the participant to. */\n  roomId: string\n  /** Unix seconds. */\n  expiresAt: number\n  /** 32 bytes, hex. Supply one only to make a proof reproducible - the\n   *  interop vectors do; everything else wants the random default. */\n  nonce?: string\n}",
    "/** Vouch for a participant at a tier, in one room, until an expiry. */\nexport function issueKindredProof(opts: IssueKindredProofOptions): KindredProof {\n  // `participant` and `roomId` are identifiers handed in by the caller -\n  // possibly typed or pasted - so they are canonicalised here, at the point\n  // they enter the proof, rather than left for `evaluateAccess`'s equality\n  // checks to paper over.\n  const participant = normaliseHex(opts.participant)\n  const room = normaliseHex(opts.roomId)\n  const nonce = normaliseHex(opts.nonce ?? bytesToHex(randomBytes(32)))\n  const sig = schnorr.sign(canonicalMessage(opts.tier, participant, room, nonce, opts.expiresAt), opts.hostSk)\n  return {\n    tier: opts.tier,\n    participant,\n    issuer: getPublicKey(opts.hostSk),\n    room,\n    nonce,\n    sig: bytesToHex(sig),\n    expiresAt: opts.expiresAt,\n  }\n}",
    "/**\n * Decide whether `participant` may join a room under `policy`.\n *\n * `ken` is one-way recognition - pinning someone's key from an authoritative\n * source, with no bond back - so it never satisfies a `kith` gate. `kin` is\n * closer than `kith` and does. Checks run cheapest first and never throw:\n * participant match, room match, expiry, issuer trust, tier, then the schnorr\n * verification last, since it is the most expensive.\n */\nexport function evaluateAccess(\n  policy: RoomPolicy,\n  participant: string,\n  proof: KindredProof | undefined,\n  now: number,\n  roomId: string,\n): { admitted: boolean; reason: string } {\n  // A members list closes the door before any tier is considered: a\n  // direct message is open in tier and shut to everybody but its two.\n  if (policy.members !== undefined && !policy.members.some((m) => hexEquals(m, participant))) {\n    return { admitted: false, reason: 'not a member' }\n  }\n  if (policy.tier === 'open') return { admitted: true, reason: 'open room' }\n  if (!proof) return { admitted: false, reason: 'no kindred proof' }\n  // Hex, compared case-insensitively throughout this function: see\n  // `hexEquals` and `vectors/README.md`. An allow-list entry, or a proof,\n  // stored in upper-case hex names exactly the same identifier and must not\n  // be rejected on case alone.\n  if (!hexEquals(proof.participant, participant)) return { admitted: false, reason: 'proof names another participant' }\n  // A proof is a grant in one room, not a bearer token - see `KindredProof`.\n  if (proof.room === undefined || !hexEquals(proof.room, roomId)) {\n    return { admitted: false, reason: 'proof names another room' }\n  }\n  if (proof.expiresAt <= now) return { admitted: false, reason: 'expired' }\n  if (!policy.admitted?.some((a) => hexEquals(a, proof.issuer))) {\n    return { admitted: false, reason: 'untrusted issuer' }\n  }\n\n  // Fail closed on a tier we do not recognise. TIER_RANK[unknown] is\n  // undefined and `undefined < 2` is false, so the obvious comparison skips\n  // the rejection branch and admits - the opposite of what a gate is for. A\n  // trusted issuer's typo, or a looser independent implementation, is all it\n  // would take.\n  const rank = TIER_RANK[proof.tier]\n  if (rank === undefined) return { admitted: false, reason: 'unrecognised tier' }\n  if (rank < (TIER_RANK[policy.tier] ?? 0)) return { admitted: false, reason: 'tier too low' }\n\n  try {\n    const message = canonicalMessage(proof.tier, proof.participant, proof.room, proof.nonce, proof.expiresAt)\n    if (!schnorr.verify(hexToBytes(proof.sig), message, hexToBytes(proof.issuer))) {\n      return { admitted: false, reason: 'bad signature' }\n    }\n  } catch {\n    return { admitted: false, reason: 'bad signature' }\n  }\n\n  return { admitted: true, reason: 'kindred proof accepted' }\n}",
    "/** Every wire-format literal this module owns (each one a kithmoot protocol string), frozen for\n *  `src/labels.test.ts`, which checks each module against its own exported\n *  list rather than scanning file text for matching comments. Pure data -\n *  adding this export changes no runtime behaviour. */\nexport const ACCESS_LABELS = [\n  \"kithmoot/v1/kindred:\",\n] as const",
  ],
})

// channel.ts: the body proven exact here is the moved code - CHANNEL_ID_INFO,
// CHANNEL_KEY_INFO, MAX_CHANNEL_NAME_LENGTH and deriveChannel. The trailing
// CHANNEL_LABELS export is not: it is the same array of two label strings as
// source's CHAT_LABELS, deliberately renamed (see EXTRACTION.md) because the
// export now lives in its own file - a rename cannot be proven "identical to
// source" by definition, so it is checked separately, on values, below.
checkExact('src/channel.ts', 'src/chat.ts', {
  bodyStart: 'codecs stay in KithMoot. */\n\n',
  bodyEnd: '\n\n/** Every wire-format literal this module owns',
  chunks: [
    "export const CHANNEL_ID_INFO = 'kithmoot/v1/channel-id/'\nexport const CHANNEL_KEY_INFO = 'kithmoot/v1/channel-key/'\n/** Bounds a channel name, which rides only in an HKDF info string and\n *  never on the wire; long enough for any sensible name. */\nexport const MAX_CHANNEL_NAME_LENGTH = 64",
    "/**\n * The room id and key a named channel lives under.\n *\n * Both derived from the room KEY, never the room id, so a party that holds\n * the id and not the key - a forwarder, a relay - cannot find the channel\n * from the room, let alone read it. Two separate HKDF expansions for the\n * same reason `deriveRoom` uses two: publishing the id reveals nothing about\n * the key. The main chat is the unnamed channel and is untouched by this:\n * its id is the room id and its key the room key, byte for byte as before.\n */\nexport function deriveChannel(roomId: string, roomKey: Uint8Array, channel?: string): { id: string; key: Uint8Array } {\n  if (channel === undefined) return { id: roomId, key: roomKey }\n  if (channel.length === 0 || channel.length > MAX_CHANNEL_NAME_LENGTH) throw new Error('channel name out of range')\n  const idBytes = hkdf(sha256, roomKey, undefined, CHANNEL_ID_INFO + channel, 32)\n  const key = hkdf(sha256, roomKey, undefined, CHANNEL_KEY_INFO + channel, 32)\n  const id = Array.from(idBytes, (b) => b.toString(16).padStart(2, '0')).join('')\n  return { id, key }\n}",
  ],
})

/** channel.ts's CHANNEL_LABELS is a deliberate rename of chat.ts's
 *  CHAT_LABELS (see the comment above); this checks the label VALUES it
 *  carries are still exactly source's two channel label strings. */
function checkLabelArrayValues(kitPath, kitConstName, sourcePath, sourceConstName) {
  const kitText = readKit(kitPath)
  const sourceText = readAtCommit(sourcePath)
  const kitMatch = kitText.match(new RegExp(`export const ${kitConstName} = \\[([\\s\\S]*?)\\] as const`))
  const sourceMatch = sourceText.match(new RegExp(`export const ${sourceConstName} = \\[([\\s\\S]*?)\\] as const`))
  if (!kitMatch) {
    failures += 1
    console.error(`FAIL (labels): ${kitConstName} not found in ${kitPath}`)
    return
  }
  if (!sourceMatch) {
    failures += 1
    console.error(`FAIL (labels): ${sourceConstName} not found in ${sourcePath}@${sourceCommit}`)
    return
  }
  if (kitMatch[1].trim() !== sourceMatch[1].trim()) {
    failures += 1
    console.error(`FAIL (labels): ${kitPath}'s ${kitConstName} values differ from ${sourcePath}@${sourceCommit}'s ${sourceConstName}`)
    printFirstDiffLine(kitMatch[1].trim(), sourceMatch[1].trim(), `${kitConstName} vs ${sourceConstName}`)
    return
  }
  console.log(`ok   (label values): ${kitPath}'s ${kitConstName} == ${sourcePath}@${sourceCommit}'s ${sourceConstName}`)
}

checkLabelArrayValues('src/channel.ts', 'CHANNEL_LABELS', 'src/chat.ts', 'CHAT_LABELS')

/** Guards against content appended after `afterMarker` that no check above
 *  would ever see (checkExact's channel.ts bodyEnd stops before
 *  CHANNEL_LABELS, and checkLabelArrayValues only reads inside its array) -
 *  asserts nothing but whitespace follows it. */
function checkNoTrailingContent(kitPath, afterMarker) {
  const kitText = readKit(kitPath)
  const idx = kitText.indexOf(afterMarker)
  if (idx === -1) {
    failures += 1
    console.error(`FAIL (trailing): ${kitPath} does not contain its declared afterMarker`)
    return
  }
  const trailing = kitText.slice(idx + afterMarker.length)
  if (trailing.trim().length > 0) {
    failures += 1
    console.error(`FAIL (trailing): ${kitPath} has unaccounted-for content after ${JSON.stringify(afterMarker)}: ${JSON.stringify(trailing.slice(0, 80))}`)
    return
  }
  console.log(`ok   (trailing): ${kitPath} has nothing after ${JSON.stringify(afterMarker)} but whitespace`)
}

checkNoTrailingContent('src/channel.ts', '] as const')

if (failures > 0) {
  console.error(`\ndiff-source: ${failures} difference(s) found against ${sourceCommit}`)
  process.exit(1)
}
console.log(`\ndiff-source: zero differences against ${sourceCommit}`)
