# SATD FROST — threshold Schnorr prototype (Phase 2 slice)

Pure, standard-library-only Python implementing the threshold signing
math behind the Phase 2 oracle tiers in `DLC_ORACLE_SPEC.md` §5.1:
**normal 5-of-7, stress 6-of-7, fallback 4-of-7**, each tier its own
FROST group key, so an attestation's tier is proven by which group
key verifies its signature (`prototype/keeper/threshold_policy.py`
judges that policy; this module produces and checks the signatures).
Curve arithmetic is reused from the Phase 1 BIP340 module
(`prototype/satd-oracle/bip340.py`) — one curve implementation — and
an aggregate signature is an ordinary 64-byte BIP340 signature under
the tier group key, verified by `bip340.schnorr_verify`. Its scalar
therefore adapts a CET exactly like the Phase 1 single-oracle
attestation: `s*G == R + e*P == T(m)` (spec §4.2/§5.3, tested).

- `frost.py` — dealer setup, signer sessions, partial verification
  with identifiable abort, aggregation, tier setups.
- `dkg.py` — distributed key generation replacing the trusted
  dealer for prototype purposes: each participant contributes its
  own polynomial, no party ever holds the group secret, faulty
  contributions abort naming the participant, and a bad/missing
  share claim is adjudicated from public evidence
  (`ComplaintSession`): the complaint broadcast names dealer and
  complainant, the dealer must publicly reveal the share it sent,
  a Feldman-valid reveal proves the complaint not upheld (false
  complainant recorded, recipient finalizes on the revealed
  share), and an invalid, equivocating, unsolicited, or absent
  reveal aborts naming the dealer. Reveals are capped fail-closed
  at threshold−2 per dealer (public points on its degree-(t−1)
  polynomial; t−1 reveals plus one participant's own share would
  reconstruct its secret contribution, so at t≤2 any complaint
  aborts) and n−2 per recipient (reveals can never sum to a final
  share). Round messages are explicit data structures;
  `dkg_transport.py` carries them over wire bytes, complaint/reveal
  broadcasts included.
- `attestation_v2.py` — the Phase 2 attestation wiring (spec
  §5.1/§5.3): the `oracle_set_id` commitment to the three tier keys
  (domain-separated SHA-256 over each tier name, threshold, oracle
  count, and x-only group key in fixed normal/stress/fallback order,
  so swapping tier keys changes the id and duplicate tier keys are
  refused), the canonical v2 message and its hash, a signer that
  refuses before signing anything the verifier or the keeper policy
  would refuse (including signing a tier label with another tier's
  setup), and a verifier that runs `keeper/threshold_policy.py`,
  checks the attestation's `oracle_set_id` against the pinned tier
  keys (plus optional vault id and price domain against `P0`), and
  BIP340-verifies the signature under only the declared tier's
  pinned key — a signature valid under another tier key rejects.
  `prepare_attestation_v2` / `assemble_attestation_v2` split the
  signer into share-independent preparation of the exact unsigned
  attestation (every refusal that does not depend on holding
  shares) and assembly of the signed dict from a completed
  aggregate, so the distributed evidence signer in
  `auth_transport.py` and the in-process collected-setup signer
  produce byte-identical attestations for the same fields and
  nonce pairs.
- `outcome_v2.py` — threshold outcome attestation per tier (spec
  §4.2/§5.1/§5.3): pre-funding announcement committing, per tier and
  vault, to the `oracle_set_id`, a designated signer set of exactly
  the tier threshold, fresh nonce pairs per signer per CET step
  (full 0..300 grid by default), and each step's group nonce `R_m`
  and adaptor point `T(m) = R_m + e*P_tier`, so the tier CET grid can
  be adaptor-signed before funding; a signer that signs only on
  price evidence passing `attestation_v2` verification for the same
  tier/vault/`P0` (never for `default`, which has no CET step),
  producing the aggregate signature whose scalar adapts exactly the
  nearest step's CET; and a fail-closed verifier (evidence, tier /
  vault / `P0` / oracle-set binding, nearest step, announced `R_m` /
  `T(m)` recomputed from the commitments, BIP340 under only the tier
  key, `s*G == T(m)`). The v2 outcome message domain-separates and
  binds oracle set, tier, vault, and `P0` (Phase 1 bytes bind none of
  tier/set/`P0` and cannot be reused across tier grids); the adaptor
  equations are Phase 1's unchanged. Burns: a step's nonce pairs sign
  at most once ever in the state object, and once an outcome is
  released a different outcome for that tier/vault is refused while
  the identical outcome re-releases byte-identically. With the
  opt-in durable burn store (`burn_store_path` at announcement,
  `restore_outcome_v2_state` after a restart) both burns persist in
  a per-announcement, checksum-enveloped, mode-0600 store file
  (announcement fingerprint, burned steps, released outcome — never
  nonce pairs or shares): the nonce burn is fsynced before any
  partial exists, the release record is fsynced before the outcome
  is returned, signing runs under an advisory file lock with the
  store re-read under it, and corrupt/foreign/missing stores fail
  closed. The store and its `<store>.lock` file carry the same
  filesystem aliasing/replacement resistance as the durable
  roster state below (`owner_lock.py` helpers, refusals wrapped
  as `OutcomeV2Error`), checked on every lock acquisition --
  the gate every attach, load, write, and signing sequence
  passes through -- and again on the load/write paths: a
  hard-linked store/lock file (`st_nlink != 1`; an alias name
  carries a different `.lock` over the same burn record), a
  store/lock file owned by a uid other than the process's
  effective user, exactly (root-owned files not exempt; a
  squatted lock inode is the squatter's to unlink/replace at
  will and cannot be `fchmod`-ed to 0600 by this process), a
  parent/ancestor directory writable by group/others without
  the sticky bit (another local user could replace the
  mode-0600 burn record and roll burns back, or rename the
  whole tree aside), and a parent/ancestor directory owned by
  neither the effective user nor root all fail closed,
  byte-identical and creating nothing; a sticky 1777 directory
  stays allowed, mode 0700 remains the recommendation.
  Announcement derivation uses Jacobian coordinates for public
  point arithmetic (cross-checked against `bip340.py`); signing
  still runs through
  `frost.Signer`/`frost.aggregate`. The share-independent pieces
  are shared with the distributed outcome adapter in
  `auth_transport.py`: `build_outcome_announcement` (announcement
  derivation from public commitments only),
  `verified_outcome_evidence_or_refuse` (the evidence gate every
  signer runs before burning), `assemble_outcome_v2` (the outcome
  dict), and `OutcomeBurnRecord` (one signer's burn/release
  record, same opt-in durable store).
- `coordinator.py` — transport-agnostic signing-session coordination:
  a strict canonical wire codec (sorted-key JSON bytes; duplicate
  keys, unknown fields, floats, bad hex, trailing data, and any
  non-canonical encoding fail closed) for the four session messages
  (commitment, round-2 request, partial, result), each binding
  version, session id, tier, group pubkey, and the 32-byte message
  hash; a `SigningCoordinator` state machine
  (collecting commitments → collecting partials → complete /
  aborted / expired) for one fixed selected signer set, with a
  domain-separated commitment-list digest, per-partial verification
  on receipt, identifiable abort on equivocation or an invalid
  partial, idempotent exact duplicates, rejection without disturbing
  the session for replayed/misbound/unauthenticated junk, and
  deadline expiry naming missing signers; and a
  `SigningParticipant` endpoint wrapping one `frost.Signer` that
  validates the round-2 request (binding, digest, its own published
  commitment) before signing, so a forged request is refused without
  burning the nonce pair. The transport-authenticated sender id is
  an explicit parameter on every receive call — authentication
  itself is the transport's job, prototyped in `auth_transport.py`
  below (mTLS/Noise or an audited equivalent in production).
- `dkg_transport.py` — transport-agnostic DKG session layer, the
  DKG counterpart of `coordinator.py`: a strict canonical wire codec
  (same fail-closed discipline) for the round 1 commitment
  broadcast, the coordinator's round 1 transcript, and the round 2
  encrypted share, each binding version, session id, tier,
  threshold, participant count, and a participant-set digest over
  the sorted participant ids and their transport public keys, so
  replay/cross-session/cross-tier/cross-set confusion rejects;
  round 2 shares encrypted to the recipient's transport public key
  (ephemeral secp256k1 ECDH reusing `bip340` point arithmetic,
  HKDF-SHA256 bound to the full session context, encrypt-then-MAC —
  a prototype custom composition, unaudited), so a round 2 share
  value never appears in plaintext on the wire (the one plaintext
  share in the schema is the complaint round's dealer reveal,
  publishing it being the evidence); a `DkgCoordinator` state machine
  (collecting round 1 → collecting round 2 → complete / aborted /
  expired) that verifies each round 1 proof of knowledge on receipt,
  issues the transcript, and routes share ciphertext retaining only
  its hash — it cannot decrypt shares — with identifiable abort on
  equivocation or an invalid round 1, idempotent exact duplicates,
  rejection without disturbing the session for
  replayed/misbound/unauthenticated/early junk, deadline expiry
  naming missing participants, and complaint-round adjudication
  (complaint/reveal broadcasts binding a commitments digest,
  judged through its own `dkg.ComplaintSession`: a valid reveal
  records the false complaint, an invalid/equivocating/unsolicited
  or absent reveal aborts naming the dealer, reveal caps abort
  fail-closed naming nobody); and a `DkgParticipantEndpoint`
  wrapping one `dkg.DkgParticipant` plus its transport secret (never
  exposed in messages) that validates the transcript (binding,
  digest, proofs, its own published commitment) before producing
  shares, so a forged transcript is refused without burning or
  revealing shares, decrypts shares addressed to it, files and
  answers complaints and adjudicates broadcasts through its own
  `ComplaintSession` (a valid reveal substitutes for the privately
  received share and finalization rechecks it; finalization
  refuses while a complaint is pending), and finalizes
  through the `dkg` Feldman path. The transport-authenticated
  sender id is an explicit parameter on every receive call, as in
  `coordinator.py`; `auth_transport.py` below now supplies it from
  the handshake for every DKG message.
- `auth_transport.py` — the authenticated transport itself, over an
  emulated in-memory pipe (labelled emulation, not sockets/TLS/
  Noise): long-term BIP340 identity keypairs pinned per participant
  id in a roster (coordinator = 0, signers 1..7) with a roster
  digest; a four-flight mutual-authentication handshake (hello,
  response, confirm, finished) in which each side signs the
  handshake transcript — binding roster digest, fresh context id,
  both ids in initiator/responder roles, and both ephemeral ECDH
  keys — and verifies the peer against the *pinned* roster key for
  the claimed id, so impersonation (another id, or a valid key not
  pinned for that id) fails and there is no unauthenticated
  fallback; directional HKDF-SHA256 channel keys bound to the
  transcript; framed messages encrypted+MACed (encrypt-then-MAC,
  verify before decrypt) with strict per-direction sequence numbers,
  so replay, duplication, reordering, tampering, truncation, and
  cross-channel/cross-session injection fail closed without
  disturbing the channel; sender identity derived from the
  handshake (`channel.peer_id`), never from a caller-supplied field
  (frames carry no sender field at all); an adversarial emulated
  relay that can drop/duplicate/hold/tamper frames; a signing
  adapter (`AuthenticatedCoordinator`/`AuthenticatedParticipant`)
  that feeds `coordinator.py` the handshake-derived signer id
  without changing its semantics; and a DKG adapter
  (`AuthenticatedDkgCoordinator`/`AuthenticatedDkgParticipant`)
  that wires `dkg_transport.py` over the same channels without
  changing its semantics: each participant holds one channel to the
  DKG coordinator (round 1 broadcasts and round 2 share submissions
  in, the round 1 transcript out) and one channel to each fellow
  participant, share bytes travel sender-to-recipient over the peer
  channel so the recipient's authenticated sender id is the
  sender's handshake identity (never the wire-claimed sender id,
  and never the coordinator vouching for a forwarded share; the
  coordinator records authenticated submissions for routing,
  equivocation detection, and completion, retaining only hashes,
  and a participant's own share is accepted by local loopback),
  complaint/reveal broadcasts travel sender-to-every-peer on the
  peer channels with a coordinator copy as the session record (the
  coordinator never relays them, so attribution stays the sender's
  handshake identity), and
  only DKG participants (1..7) get registered channels — a fully
  authenticated roster peer outside the participant set is refused
  a channel it could inject DKG messages on; and an evidence
  adapter (`AuthenticatedEvidenceCoordinator` /
  `AuthenticatedEvidenceParticipant`) that wires the attestation v2
  price-evidence signer over the same channels: the coordinator
  and every selected participant independently prepare the exact
  unsigned attestation from the same fields and derive the session
  message hash from it (a participant never signs a hash it did not
  itself validate, and a coordinator that prepared different
  fields cannot collect partials for them), each participant holds
  only its own share in a single-use `frost.Signer` and sends its
  commitment and partial only on its own authenticated channel, and
  only selected signers get registered channels — an impersonator
  fails the handshake and an authenticated non-selected peer is
  refused registration, so neither can inject a commitment or
  partial attributed to a selected signer, and the coordinator
  (public data and partials only, never shares or nonce secrets)
  cannot substitute or forge a partial for a signer who did not
  send it. On completion the coordinator assembles the attestation
  in exactly the in-process signer's shape and, when policy state
  was supplied, re-verifies it through `verify_attestation_v2`
  before handing out the result; each participant accepts a result
  only if it is bound to its own session/tier/group key/prepared
  hash and selected set and verifies under the pinned tier key.
  The selected set is fixed per session (any-`t`-of-7 flexibility
  in choosing it, recovery by fresh session with fresh nonce
  pairs); and an outcome adapter
  (`AuthenticatedOutcomeCoordinator` /
  `AuthenticatedOutcomeParticipant`) that wires threshold outcome
  signing over the same channels: each designated signer holds
  only its own share and its own per-step nonce pairs and
  publishes only commitments, the coordinator (public data only,
  no share and no nonce pair) aggregates them into the identical
  announcement the in-process creator derives for the same pairs,
  and each participant accepts the announcement only after
  rebuilding it from its commitments (`R_m`/`T(m)` recomputed for
  every step) and checking its own commitments. The signing
  request carries the price evidence plus the policy inputs
  (breaker/maturity/quorum/`now`; tier keys stay pinned at
  construction), and every designated participant independently
  runs the exact `verified_outcome_evidence_or_refuse` gate (tier
  match, `verify_attestation_v2`, `default` refused, step
  derivation) before burning or signing, so unverified evidence
  burns nothing. A participant burns its step before producing
  its partial (durably first with its opt-in per-signer burn
  store), pins the first outcome it partials for, and never
  re-signs a burned step: an identical re-request after release
  re-releases the recorded outcome byte-identically without
  re-signing, a conflicting outcome is refused, and a
  burned-but-unreleased step never signs again. Only designated
  signers get registered channels, sender attribution is
  `channel.peer_id`, the coordinator verifies each partial on
  receipt (invalid partial or equivocation aborts naming the
  signer), and the completed outcome is assembled and
  self-verified through `verify_outcome_v2` before release,
  byte-identical to the in-process signer's for the same
  announcement, evidence, and nonce pairs. Outcome wire messages
  are strict canonical JSON binding session, tier, group key,
  announcement fingerprint, step, and outcome message, so frames
  cannot be replayed across announcements, steps, or sessions.
  The designated announced set and its liveness tradeoff are
  unchanged.
- `socket_transport.py` — the same handshake flights and channel
  frames over a real TCP connection, replacing the emulated relay
  as the byte pipe: 4-byte big-endian length-prefixed framing with
  a strict maximum frame size (the largest channel frame; zero or
  oversized lengths are refused from the prefix alone, before any
  body is read), exact reads/writes over partial and coalesced TCP
  segments, and a whole-frame deadline for connect/accept and each
  framed read/write (a slow-drip peer cannot hold a connection by
  trickling inside a per-`recv` timeout). EOF, truncation,
  oversized/zero length, timeout, and reset are terminal — socket
  and channel close, `SocketTransportError`, no resynchronization
  and no plaintext or unauthenticated fallback; a tampered or
  replayed channel frame raises `FrameRejected` and leaves the
  connection and sequence state undisturbed for an honest
  retransmission, exactly as the in-memory channel does. Sender
  identity is still `channel.peer_id` from the handshake — the
  framing adds no sender field. `listen`/`SocketListener.accept`
  and `connect` run the full mutual handshake and hand out a
  `SocketConnection` (`send_message`/`receive_message`, plus
  `send_frame`/`receive_frame` for adapter callers); the
  `auth_transport` adapters compose by wrapping their established
  channel in a `SocketConnection` after exchanging flights with
  `write_framed`/`read_framed`, which is how the signing, DKG,
  evidence, and outcome sessions below are driven over sockets.
  Loopback-proven prototype framing
  around a custom unaudited composition — not production
  transport: no TLS/Noise, reconnection only as manual
  primitives (a closed `connect`-created connection can
  `reconnect()` to the same pinned peer -- fresh TCP
  connection and fresh handshake, new keys, restarted
  sequences, effective options reused, nothing resent
  automatically and pre-failure delivery ambiguous -- or retry
  that attempt bounded with backoff via the opt-in
  caller-driven `reconnect_with_backoff(...)`, a deterministic
  capped exponential delay schedule between attempts, each a
  full fresh pinned handshake an impersonator just fails;
  accepted/directly constructed connections cannot, and there
  is no background thread, no automatic reconnection on
  send/receive failure,
  pooling only as the opt-in caller-driven `SocketConnectionPool`
  (bounded idle connections per pinned peer, optional idle expiry,
  exclusive checkout; closed/buffered-message/expired connections
  discarded, never pooled; no background thread, and a health-check
  ping on checkout only when the caller opts in with
  `health_check_timeout` -- each idle candidate is then pinged
  before handout and discarded/replaced on failure or on buffering
  an application message, but the peer must be servicing
  `receive_message()`/`ping()` to pong, so a busy-but-alive peer can
  false-positive and lose its healthy idle connection; without the
  opt-in liveness is unproven and a stale connection may fail
  fail-closed on first use for the caller to discard and retry; no
  automatic reconnection or replacement of a checked-out
  connection; borrowers share one
  authenticated session -- sequences, session keys, retained last
  frame, and counters carry over -- so pool only within one
  trust/application context), and no session resumption/replay),
  keepalive only as an
  opt-in (`keepalive=True` for `SO_KEEPALIVE` with OS-default
  tuning, or `keepalive=(idle_seconds, interval_seconds,
  probe_count)` for `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT`
  tuning where the platform exposes them -- a tuning tuple is
  refused during validation where it does not, never silently
  downgraded; default off, listener default inherited by
  `accept` with explicit override including `False` for off,
  kernel probes only, and a
  dead peer surfaces only after idle + interval x probe_count
  as a fail-closed socket error; keepalive itself neither
  reconnects nor replays anything), heartbeat only as a manual
  primitive (`ping()` sends an authenticated ping over the
  channel and waits under one overall deadline for the matching
  pong, auto-ponged by a peer servicing `receive_message()` /
  `ping()` -- simultaneous pings cross and both complete --
  with application messages arriving during the ping buffered
  FIFO for the next `receive_message()` and the reserved
  heartbeat prefix refused by `send_message`; no
  automatic/background heartbeat, no liveness guarantee, a
  busy-but-alive peer can false-positive a timeout and a failed
  ping closes the connection; never mid-adapter-round, where
  the unfiltered adapter path would reject the heartbeat
  plaintext as malformed protocol),
  retransmission only as a manual last-frame primitive
  (`SocketConnection` retains an immutable copy of the last
  frame successfully handed to the socket, `send_message`
  included, and `resend_last_frame()` rewrites those exact
  bytes -- no re-encryption, no sequence advance -- so a frame
  tampered in transit and rejected by the peer can be resent
  byte for byte; no ACK/NACK protocol, so the sender learns of
  a rejection only via an application-level signal or a missing
  acknowledgement, no automatic retransmission, and no
  multi-frame buffer -- resend before sending the next message,
  since resending the last frame cannot fill an earlier
  sequence gap, and resending an already-accepted frame is a
  replay the peer rejects undisturbed; retained bytes are never
  exposed publicly, only `has_last_frame` /
  `last_frame_retransmissions`, and `close()` drops them),
  junk-frame limiting only as two opt-in limits --
  a consecutive-rejected-frame budget
  (`max_consecutive_rejected_frames`) and a sliding time-window
  rate limit (`rejected_frame_rate_limit=(max_rejected_frames,
  window_seconds)`; an accepted frame resets the streak but not
  the window history, and whichever limit trips first closes
  the connection) -- both defaulting to unlimited, beyond the
  size cap and deadlines, and
  identity provisioning/revocation remain
  deployment work (rotation certificates: `roster_rotation.py`).
- `reshare.py` — proactive resharing core (post-v1.0): same
  participants, threshold, and group key; each dealer contributes a
  zero-constant delta polynomial (commitments only for j>=1, so the
  group secret cannot shift), subshares Feldman-verified, bad dealers
  disqualified by evidence-carrying complaint with reveals capped
  below threshold-1 (at threshold-1 the zero constant reconstructs
  the delta and the session aborts fail-closed), qualified set of at
  least threshold required, contributions bound to a session id
  hashing the old sharing and epoch (replay across epochs/tiers
  refused), new public parameters derivable from public data alone.
  Old-share deletion is unprovable -- resharing only bounds a
  per-epoch adversary.
- `reshare_transport.py` — resharing over the authenticated peer
  channels (post-v1.0): each participant holds only its own old
  share; a contribution frame carries the dealer's public delta
  commitments plus exactly that recipient's subshare (own subshare
  by local loopback, transcript holds commitments only), complaints
  are broadcast evidence judged by the core with duplicate pairs
  refused so one reveal never counts twice against the cap, and
  derivation requires a transcript digest (session, all
  commitments, disqualified/qualified sets) from every participant,
  all equal -- an equivocating dealer, partial delivery, or an
  unseen complaint makes digests disagree or never arrive and
  nobody derives, old sharing in force. Sender identity is the
  channel's handshake-derived peer id (claimed dealer/complainant/
  sender must match), non-participants get no peer channel, every
  message binds the session id, and contributions/complaints close
  once a participant sends its digest. Full participation is
  required to derive -- one offline participant stalls the epoch,
  safely, since the old sharing stays valid.
- `roster_rotation.py` — identity-key rotation for the pinned
  roster (post-v1.0): a participant hands its id to a fresh identity
  key with a certificate signed by both the old pinned key
  (authorization) and the new key (possession) under distinct role
  tags, binding epoch (genesis 0, +1 per certificate), participant
  id, both keys, predecessor roster digest, and the full successor
  roster (same participant set, exactly one key changed, successor
  digest recomputed). Chains verify from a pinned genesis roster;
  replay/gap/reorder, membership changes, key aliasing, and forged
  or reflected signatures fail closed. A live endpoint adopts a
  certificate via `AuthEndpoint.apply_roster_rotation`: it tracks
  its roster epoch (genesis 0 by default), adopts only between
  sessions (refused while a handshake it started or answered is
  in flight or a channel it established is open) and only at
  exactly the next epoch, and a self-rotation requires supplying
  the successor identity (same id, the certificate's new key)
  while rotating another participant refuses one. After adoption,
  handshakes pin the successor roster: the new key handshakes
  under the same id, the old key is refused like an impersonator,
  and mixed-epoch peers fail. Adoption is in-memory only unless
  the endpoint opts into the durable roster-state store below.
  Rotation proves continuity, not
  legitimacy: a compromised old key rotates to the attacker just
  as validly, a lost key cannot rotate (no revocation/recovery
  certificate, by design), and agreement on which chain is
  current is deployment work.
- `roster_state.py` — durable roster-rotation state (post-v1.0):
  an endpoint that opts in persists the pinned genesis roster,
  the full accepted certificate chain, and the current epoch in
  one strict canonical JSON envelope (exact fields, duplicate
  keys/wrong types refused, checksum, size cap), written like
  the outcome burn store (temp file in the same directory, mode
  0600, fsync, atomic rename, directory fsync, symlink refusal,
  advisory lock). `apply_roster_rotation` persists the new
  certificate atomically before the in-memory adoption takes
  effect; a persistence failure changes nothing and the old
  roster stays in force. Restore re-verifies the whole chain
  from genesis (any tamper/gap/reorder/forged certificate fails
  closed, never a silent reset to genesis) and refuses an
  identity that does not match the current roster pin, so a
  retired key cannot resurrect an endpoint; a missing file
  refuses (only explicit genesis creation writes one, and it
  refuses to overwrite). Honest limits: rolling the whole file
  back to an older valid state revives the pre-rotation roster
  if the store is used alone -- the separate monotonic anchor
  below narrows that -- the genesis in the file is a trust root
  (pin its digest out of band via `expected_genesis_digest`;
  store-directory write access is part of the TCB), and the
  identity private key is never persisted by the store.
- `roster_anchor.py` — durable monotonic anchor for roster state
  (post-v1.0): a deliberately separate file (different
  directory/mount/backup than the state file) recording only a
  high-water mark -- genesis digest it is bound to, highest
  epoch observed, roster digest and chain digest (genesis plus
  every certificate's wire bytes in order) at that epoch -- in
  the same strict envelope/atomic-write discipline as the state
  store. `observe` persists before returning success and
  refuses a lower epoch (`RollbackDetected`) or the anchored
  epoch with different digests (`ForkDetected`); same
  epoch/digests is idempotent. Adoption ordering is persist in
  the store, observe in the anchor, then swap in memory, so an
  anchor failure leaves the store ahead and restore heals the
  stale anchor. Restore with an anchor refuses a rolled-back
  or forked store before the endpoint exists; recovery is
  importing the self-verifying certificate chain from any
  honest peer (`export_roster_chain`/`import_roster_chain`:
  verified from the pinned genesis, strictly longer,
  prefix-extending, reaching at least the anchored epoch, only
  between sessions, all-or-nothing), with a manually
  constructed rolled-back endpoint quarantined from handshakes
  until the import reaches the anchor. Rolling back both files
  consistently, or every peer, remains undetectable -- a truly
  external witness is still post-v1.0 -- and a missing/corrupt
  anchor fails closed, never silently resetting the mark.
- Adapter endpoint injection (post-v1.0): every application
  adapter -- signing, DKG, evidence, and outcome
  coordinator/participant pairs in `auth_transport.py`, plus
  `AuthenticatedReshareParticipant` in `reshare_transport.py` --
  accepts an optional `endpoint=`, the caller's durable
  `AuthEndpoint` (roster-state store, monotonic anchor, adopted
  rotation certificates, quarantine state, ephemeral-reuse
  tracking), and runs its one session on that object itself
  (`adapter.endpoint is endpoint`), reused sequentially across
  sessions. The endpoint must match the supplied identity
  (participant id and identity key) and pin the same roster
  digest as the supplied roster -- a split roster in either
  direction refuses instead of silently diverging -- and a
  quarantined endpoint refuses adapter construction immediately,
  before evidence/outcome session preparation, nonce generation,
  or burn-store attachment. `endpoint=None` (the default) builds
  a fresh in-memory endpoint, exactly as before (claimed by its
  adapter too, so the rule is uniform). One live adapter per
  endpoint at a time is enforced by an in-process endpoint
  claim taken at construction: a second adapter on the same
  endpoint refuses while the first is live, validation
  refusals never take or steal a claim, rotation adoption and
  chain import refuse while a claim is live (even before any
  handshake), and the adapter's `close()` (idempotent,
  token-checked; it does not close channels, and using an
  adapter after `close()` is caller error) or dropping the
  adapter releases the claim. Cross-process exclusion sits at
  the durable files: opening/creating the roster-state store or
  monotonic anchor takes ownership of that file
  (`owner_lock.py` -- non-blocking advisory flock on
  `<state>.owner.lock`, mode 0600, held for the store/anchor
  object's lifetime), so a second process opening the same
  files -- to build an endpoint, run an adapter, or adopt a
  rotation -- fails closed before reading or writing anything,
  leaving the files byte-identical. Ownership is released by
  `AuthEndpoint.close()` (refused while an adapter claim or
  channel is live; it closes the attached store/anchor),
  closing the store/anchor, dropping the last owning object,
  or process exit/crash (the kernel drops the flock, so no
  stale lock survives); an adapter's `close()` ends only its
  in-process claim, not ownership between sessions. Objects for
  the same file inside one process share ownership, so
  in-process behavior is unchanged. Filesystem aliasing and
  replacement are refused before ownership is taken and again
  on every write: a state/anchor/owner-lock/write-lock file
  with `st_nlink != 1` (a hard-linked alias would carry a
  different owner lock over the same inode), a
  state/anchor/owner-lock/write-lock file owned by a uid
  other than the process's effective user, exactly
  (root-owned files are not exempt: a squatted lock inode is
  the squatter's to unlink/replace at will, sticky bit or
  not, and cannot be `fchmod`-ed to 0600 by this process, so
  it refuses with the package's fail-closed error, never
  adopted), a parent or ancestor directory writable by
  group/others without the sticky bit (another local user
  could replace the mode-0600 files, or rename the whole
  state tree aside and substitute their own), and a parent
  or ancestor directory owned by neither the process's
  effective user nor root (mode bits do not bind a
  directory's owner) all fail closed, leaving files
  byte-identical; a sticky writable directory (1777, like
  `/tmp`) owned by this user or root remains allowed at any
  level because only an entry's owner (or the trusted
  directory owner) may unlink/rename it there, and mode 0700
  remains the recommendation. Honest limits: flock is
  advisory -- it binds cooperating processes using this
  package, not direct file edits as the same user, lock-file
  deletion/replacement by its owner, check-then-use races
  between checks, name confidentiality / squatting denial of
  service on not-yet-created names in a sticky shared
  directory, a stale hard link/copy left behind by an
  atomic-replace write (indistinguishable from a restored
  backup; the anchor is the defense), or another host sharing
  the files over NFS.
- `tests/test_frost.py` — unittest suite (thresholds and subsets,
  tier separation, forged 4-of-5 aggregate, tampered partial/share,
  swapped commitment, nonce-reuse refusal, deterministic vector,
  outcome adaptor relation, malformed-input refusals).
- `tests/test_dkg.py` — DKG suite (honest DKG per tier + signing,
  t−1 cannot sign or reconstruct, identifiable abort on tampered
  share/commitment/proof and missing/duplicate/misaddressed
  messages, complaint adjudication: false complaint exposed by
  valid reveal, invalid/absent/malformed/equivocating/unsolicited
  reveal naming the dealer, per-dealer and per-recipient reveal
  caps aborting fail-closed, malformed/duplicate/late complaints
  refused, adjudicated DKG finalizing byte-identical and signing,
  even-y normalization, seeded determinism).
- `tests/test_attestation_v2.py` — attestation v2 suite
  (`oracle_set_id` determinism/tier-swap/refusals, end-to-end
  sign+verify per tier mixing dealer and DKG setups, tamper and
  tier-relabel rejection, breaker/fallback/900-second rules at sign
  and verify, malformed input failing closed, odd-cent `P0` price
  domain).
- `tests/test_coordinator.py` — coordinator suite (happy path
  normal 5-of-7, a different 5-subset, and stress 6-of-7 driven only
  through wire bytes; replay/wrong-binding/sender-mismatch/
  non-selected/early-partial/off-curve rejection without disturbing
  the session; equivocating commitment and partial and invalid
  partial aborting naming the signer; exact duplicates idempotent;
  dropout past the deadline expiring naming the missing signers;
  forged round-2 requests refused without nonce burn, then the
  honest request signs; malformed wire bytes failing closed).
- `tests/test_dkg_transport.py` — DKG transport suite (happy path
  normal 5-of-7 driven only through wire bytes,
  deriving the same shares/public parameters as the in-process DKG
  and signing BIP340-verifiably; round 2 share plaintext and
  transport secrets absent from wire bytes and coordinator state;
  replay/cross-tier/cross-set/sender-mismatch/non-participant/
  early-share/off-curve rejection without disturbing the session;
  equivocating round 1 and share and invalid round 1
  (proof/count/off-curve) aborting naming the participant; exact
  duplicates idempotent including after completion; dropout past
  the deadline expiring naming missing participants in both rounds;
  forged transcripts refused without burning shares, then the
  honest transcript accepted; tampered/misaddressed/plaintext-field
  shares failing closed; equivocating MAC-valid share aborting the
  endpoint; bad Feldman share aborting finalize naming the sender;
  complaint round over wire bytes: false complaint exposed by the
  dealer's reveal and finalizing byte-identical, bad/missing share
  made whole by the reveal, invalid/malformed/unsolicited/absent
  reveal aborting naming the dealer, reveal caps aborting
  fail-closed naming nobody, junk complaints refused undisturbed;
  malformed wire bytes failing closed).
- `tests/test_outcome_v2.py` — outcome v2 suite (grid math
  cross-checked against the Phase 1 oracle module, Jacobian public
  arithmetic cross-checked against `bip340.py`, announcement
  determinism/key-binding/full 301-step grid, happy path per tier
  with the adaptor equation checked independently, boundaries and
  tie, burn/re-release/conflicting-outcome refusal, cross-tier
  relabel, wrong vault/`P0`/oracle set, `default` evidence,
  below-threshold and non-designated signer sets, tampered
  signature/`R`/announcement).
- `tests/test_outcome_v2_durable.py` — durable outcome burn suite
  (opt-in per-announcement burn store: release persists and
  re-releases byte-identically after a simulated restart without
  nonce pairs, conflicting outcomes refused after restart, a step
  burned without a release stays burned while other steps still
  sign, corrupt/truncated/checksum-tampered/foreign/missing/
  symlinked stores refused, semantically tampered payloads with a
  recomputed checksum refused, burn/release persist failures hand
  out no partials or outcome and heal on re-request, rollback
  healed by a live state's memory, concurrent conflicting signers
  produce exactly one outcome and concurrent identical signers sign
  exactly once, store/lock mode 0600, no nonce or share material
  in the store file; filesystem resistance with real filesystem
  operations: hard-linked store refused under both names and
  hard-linked lock refused with nothing created, group/other-
  writable non-sticky parent and ancestor directories refused
  before anything is created and a parent made writable after
  creation refusing the next sign/restore, sticky writable
  parent allowed, foreign-owned lock squat in a sticky
  directory and foreign-owned store/lock refused
  byte-identical, refusals burning nothing).
- `tests/test_auth_transport.py` — authenticated transport suite
  (roster digest/validation, honest handshake both directions,
  impersonation by unpinned key / another participant's key / wrong
  roster / unknown id, tampered response/confirm/finished, replayed
  flights, malformed flights and ephemeral-reuse refusal; frame
  roundtrip, tamper/replay/reorder/truncation/cross-session and
  cross-direction injection failing closed with the channel
  undisturbed, emulated-relay drop/duplicate/tamper/hold; and a full
  normal 5-of-7 signing session over authenticated channels through
  the relay, plus an impersonator claiming a selected signer, an
  authenticated non-selected signer claiming a selected id, and
  relay replay/tamper of partials, none of which disturbs the
  session before it completes BIP340-verifiably).
- `tests/test_auth_evidence_transport.py` — evidence-signing-over-
  authenticated-channels suite (full normal 5-of-7 price-evidence
  round driven only through authenticated channels over the
  emulated relay, byte-identical to the in-process collected-setup
  signer for the same fields and nonce pairs and accepted by the
  unchanged verifier; an impersonator with an unpinned key and one
  with another participant's roster key claiming a selected signer,
  authenticated non-selected peers, and a forged coordinator all
  refused without disturbing the session; an authenticated signer
  claiming another signer's id in a commitment and in a partial
  rejected because sender identity comes from the handshake; relay
  duplication/tamper/drop/hold/reorder of commitment, round-2,
  partial, and result frames failing closed with honest
  retransmission recovering; a coordinator that prepared different
  attestation fields collecting nothing; a bogus substituted
  result refused by the participant; adapter constructor and
  prepare/assemble validation failing closed).
- `tests/test_auth_dkg_transport.py` — DKG-over-authenticated-
  channels suite (happy path normal 5-of-7 driven only through
  authenticated channels over the emulated relay, deriving the same
  shares/public parameters as the in-process DKG and signing
  BIP340-verifiably; an impersonator with an unpinned key and one
  with another participant's roster key claiming a participant id,
  an authenticated non-participant roster peer, and a forged
  coordinator all refused without disturbing the session; an
  authenticated participant claiming another participant's id in a
  round 1 broadcast, a share submission, and a direct share
  delivery rejected because sender identity comes from the
  handshake; relay duplication/tamper/drop/hold/reorder of round 1,
  transcript, share-submission, and share-delivery frames failing
  closed with honest retransmission recovering; replay after
  completion rejected; equivocating round 1 over an authenticated
  channel aborting naming the participant; false-complaint
  broadcast adjudicated over the peer channels with a coordinator
  copy, a forged complaint claiming another complainant rejected
  by handshake attribution; adapter constructor and
  unestablished-channel validation failing closed).
- `tests/test_auth_outcome_transport.py` — outcome-signing-over-
  authenticated-channels suite (full normal 5-of-7 announcement
  and outcome round driven only through authenticated channels
  over the emulated relay, announcement and outcome byte-identical
  to the in-process collected-setup path for the same nonce pairs
  and accepted by the unchanged verifier; structural proof the
  coordinator holds no share/nonce pair and each participant only
  its own; an impersonator with an unpinned key and one with
  another participant's roster key claiming a designated signer,
  authenticated non-designated peers, and a forged coordinator all
  refused without disturbing the session or burning anything; an
  authenticated signer claiming another signer's id in a partial
  rejected because sender identity comes from the handshake, an
  invalid partial aborting naming its signer, and a bogus
  substituted result refused by the participant; relay
  duplication/tamper/drop/hold/reorder of commitment,
  announcement, request, and partial frames failing closed with
  honest retransmission recovering; default/wrong-tier/stale
  evidence and a coordinator-claimed step refused at the
  participant with nothing burned, then the honest request
  signing; identical re-release byte-identical and conflicting
  outcomes refused at both sides; a burned-but-unreleased step
  never re-signing, including across a restart with the
  per-participant durable burn store; announcement equivocation
  aborting and a substituted announcement refused; adapter
  constructor and strict wire-codec validation failing closed).
- `tests/test_socket_transport.py` — socket transport suite (full
  mutual handshake and encrypted round-trip including empty and
  128 KiB messages over real loopback TCP on an ephemeral port;
  accept/handshake/receive timeouts fail-closed; impersonator with
  an unpinned key, wrong-roster initiator, and forged responder
  all refused with no channel established; a framing-aware
  byte-flipping proxy replaying and tampering channel frames in
  transit, both rejected with the honest retransmission then
  accepted; EOF/truncated prefix/truncated body and
  oversized/zero length prefixes refused fail-closed, the latter
  from the prefix alone without reading a body; partial-segment
  and coalesced-frame exact reads over a socketpair and partial
  writes completed; frame-size limits and bad arguments failing
  closed; a full normal 5-of-7 signing session whose every
  handshake flight and wire message travels over sockets, the
  result BIP340-verified by every participant; and a full normal
  5-of-7 DKG session over sockets -- all 28 handshakes, round 1,
  transcript, share submissions and peer share deliveries, a
  complaint/reveal broadcast pair (the complaint frame to one peer
  byte-flipped in transit by the proxy, rejected undisturbed, then
  accepted on honest retransmission), and all-participant
  verdict-digest agreement before finalization -- deriving the
  in-process shares/public parameters and signing
  BIP340-verifiably; a full normal 5-of-7 attestation v2 evidence
  round over sockets -- commitments, round-2 request, partials,
  and result, one commitment frame byte-flipped in transit by the
  proxy, rejected undisturbed, then accepted on honest
  retransmission -- byte-identical to the in-process signer and
  accepted by the unchanged verifier; and a full normal 5-of-7
  outcome announcement/signing round over sockets -- announcement
  commitments and broadcast, signing request, partials, and
  result, one partial frame byte-flipped in transit by the proxy,
  rejected with the coordinator undisturbed and the signer's step
  staying burned, then accepted on honest retransmission without
  re-signing -- announcement and outcome byte-identical to the
  in-process path and accepted by the unchanged verifier; and
  the opt-in bounded caller-driven `SocketConnectionPool` --
  reuse of the same connection object per pinned peer with
  traffic still flowing, per-peer separation with a wrong-peer
  factory result closed and refused, the idle cap discarding
  excess releases, closed or buffered-message connections
  discarded instead of pooled, double/foreign release refused
  undisturbed, pool close semantics, strict validation, and
  idle expiry under an injected clock).

- `tests/test_reshare.py` — resharing suite (same group key with new
  shares signing, independent delta arithmetic, threshold-sized
  dealer subset, second epoch, disqualification and false complaints,
  reveal-cap abort, too-few-qualified abort, replay/duplicate/
  non-participant refusals).
- `tests/test_reshare_transport.py` — resharing-over-channels suite
  (full 5-of-7 epoch deriving byte-identical shares/public
  parameters to the in-process core and signing BIP340-verifiably,
  bad-dealer complaint disqualifying over broadcast evidence,
  equivocating dealer blocking derivation everywhere, outsider/
  impersonation/misaddressed/wrong-session/replay refusals,
  partial-transcript and missing-digest refusals, threshold-2
  reveal-cap abort).
- `tests/test_roster_rotation.py` — roster-rotation suite (apply
  changing only the named key, new key handshaking while the old
  key is refused, chains from genesis, double rotation, replay/
  gap/reorder, other-roster, forged/reflected signatures, tampered
  fields, membership/aliasing refusals, strict wire round-trip,
  mixed-epoch handshake refusal).
- `tests/test_roster_rotation_endpoint.py` — endpoint-adoption
  suite (adopting another participant's rotation and a
  self-rotation with the successor identity, new key handshaking
  while the old key is refused at the adopted peer, missing/wrong
  successor identity and identity-on-another's-rotation refusals
  with no state change, gap/replay/forged/foreign refusals, a
  two-rotation chain, refusal during an in-flight handshake and
  with an open channel, mixed-epoch refusal, constructor epoch
  for a directly pinned successor roster).
- `tests/test_roster_state.py` — durable roster-state suite
  (genesis/one-rotation/two-rotation round-trips restoring the
  correct epoch and roster, restored endpoint handshaking with
  the new key and refusing the old, tampered/truncated/
  extra-field/duplicate-key/reordered/genesis-swapped files
  failing closed, injected persistence failure leaving the
  in-memory roster and old key in force, identity-mismatch and
  missing-file restore refusals, symlink refusal, mode 0600,
  divergent-writer refusal).
- `tests/test_roster_anchor.py` — monotonic roster-anchor suite
  (create/observe/check happy path with idempotent re-observe,
  rollback and same-epoch fork observations refused with no
  change, genesis-mismatch refusal, create-overwrite/missing/
  corrupt/tampered/duplicate-key/wide-mode/symlink anchors
  failing closed, endpoint rotation advancing the anchor and a
  stale anchor healing on restore, restore refusing a
  rolled-back or forked store file, chain import recovering a
  quarantined rolled-back endpoint -- including a self-rotation
  -- to handshaking with the new key and refusing the old,
  partial/shorter/equal/forked/forged imports refused with no
  change, import during an open channel refused, injected
  anchor-observe failure ordering, no-anchor behavior
  unchanged).
- `tests/test_durable_owner_lock.py` — cross-process ownership
  suite (real subprocesses refused while an adapter is live and
  between sessions, durable files byte-identical after refused
  attempts and the holder still rotating, release by endpoint
  close / last same-process close / dropping the owner /
  process exit / SIGKILL crash with no stale lock, a forked
  child not inheriting ownership, closed store/anchor/endpoint
  refusals, owner-lock symlink refusal, in-memory endpoints
  creating no lock files, hard-linked state/anchor/lock files
  refused under either name, group/other-writable non-sticky
  parent/ancestor directory and other-owned parent/ancestor
  directory refused with nothing created, foreign-owned
  state/anchor/owner-lock/write-lock files refused -- a
  world-writable squatted lock name in a sticky directory
  included -- with nothing created or changed, sticky
  writable and private 0700 directories allowed).
- `tests/test_adapter_endpoint.py` — adapter endpoint-injection
  suite (every signing/DKG/evidence/outcome/reshare adapter
  running on the supplied durable endpoint object itself,
  fresh-endpoint default unchanged, non-endpoint /
  participant-id / same-id-different-key / split-roster in both
  directions / quarantined-endpoint refusals -- the last before
  outcome burn-store side effects -- garbage identity/roster
  failing closed, a full normal 5-of-7 signing session on
  endpoints that adopted a signer rotation between sessions
  with the retired identity refused, and sequential endpoint
  reuse across sessions keeping ephemeral-reuse tracking).

Run: `python3 -m unittest discover -s prototype/frost/tests -v`
(from the repo root; the pure-Python affine arithmetic is slow, so
the suite takes several minutes).

## Math summary

Standard two-round FROST, adapted to BIP340 x-only keys:

- **Setup (DKG, or trusted dealer — see limits).** The dealer path
  is Feldman VSS: degree-(t−1) polynomial `f` over Z_n, `f(0)` the
  group secret, share `s_i = f(i)` for signer ids 1..7 (never 0),
  coefficient commitments `C_j = a_j*G`, verification shares
  `Y_i = s_i*G`. If `f(0)*G` has odd y, all coefficients are negated
  so the group point is the even-y BIP340 lift of the x-only group
  key. Any share checks against the commitments:
  `s_i*G == sum_j i^j * C_j`. The DKG path (`dkg.py`) reaches the
  same public parameters with no dealer: each of the 7 participants
  contributes its own degree-(t−1) polynomial `f_i`, broadcasts
  Feldman commitments `a_i_j*G` plus a Schnorr proof of knowledge of
  `a_i_0` (round 1), and sends `f_i(k)` to participant `k`
  (round 2). Each participant verifies every received share against
  the sender's commitments, sums them into its final share
  `s_k = sum_i f_i(k)`, and derives aggregate commitments
  `C_j = sum_i a_i_j*G`, the group key, and verification shares
  `Y_k = sum_j k^j * C_j` from the public transcript alone — every
  participant derives identical `GroupPublic` values, and no party
  ever holds or computes the group secret `sum_i a_i_0`. If the
  group point has odd y, everyone negates their final share and the
  aggregate commitments together (the same even-y rule as the
  dealer). A missing, duplicated, malformed, or invalid contribution
  aborts finalization naming the responsible participant; the DKG
  never proceeds with a subset of contributions. Each tier runs its
  own DKG (`generate_tier_dkgs`), and tier group-key collisions are
  refused.
- **Round 1.** Each signer in the subset `S` (|S| ≥ t) generates a
  hiding+binding nonce pair `(d_i, e_i)` from `secrets` and publishes
  compressed commitments `D_i = d_i*G`, `E_i = e_i*G`.
- **Round 2.** Binding factor `rho_i` is a domain-separated
  hash-to-scalar (`SATD-FROST/binding-v1`) over the group key, the
  32-byte message hash, the canonical sorted commitment list, and
  the signer id. Group nonce `R = sum_i (D_i + rho_i*E_i)`; if `R`
  has odd y, the nonce contribution flips sign in every partial
  (BIP340 even-y `R`). Challenge `c` is the BIP340 challenge over
  `R_x || P_x || msg`; `lambda_i` is the Lagrange coefficient of `S`
  at `x = 0`. Partial: `z_i = flip*(d_i + rho_i*e_i) + c*lambda_i*s_i`.
- **Aggregation.** Each partial is verified first,
  `z_i*G == flip*(D_i + rho_i*E_i) + c*lambda_i*Y_i`, and an invalid
  partial aborts naming its signer (identifiable abort). The
  aggregate `R_x || sum(z_i)` is checked with `bip340.schnorr_verify`
  before release.

Safety rails in the API: subsets below threshold, duplicate or
unknown signer ids, malformed/off-curve commitment points, and
messages that are not exactly 32 bytes (the attestation layer signs
SHA-256 hashes, spec §5.3) are all refused. A `Signer` object is one
session: it consumes its nonce pair on signing and refuses any
second use. Deterministic coefficients/nonces can be injected for
tests; the defaults are secure randomness.

## Honest limits

- **DKG prototype over authenticated channels (loopback sockets
  and emulated relay in tests).**
  `dkg.py` removes the trusted dealer — no party holds the group
  secret — `dkg_transport.py` carries its round messages over wire
  bytes, and `auth_transport.py` now wires that session layer over
  its authenticated channels (below): round 2 shares are encrypted
  to the recipient's transport key, submitted to the coordinator
  for routing/equivocation/completion records (it retains only
  share wire hashes and cannot decrypt them), and delivered
  sender-to-recipient over peer channels so sender identity is
  handshake-derived, never wire-claimed or coordinator-vouched.
  The coordinator is a single point for liveness, not safety, and
  its "complete" means shares were submitted, not accepted by
  recipients. The DKG adapter's channels are now carried over
  real TCP by `socket_transport.py` (below): a full normal 5-of-7
  DKG, complaint/reveal broadcasts and verdict-digest agreement
  included, is driven over loopback sockets in tests, alongside
  the signing session and the evidence and outcome adapters
  (below). Production identity binding is
  mTLS/Noise or an audited equivalent with provisioned identity
  keys, the share encryption and the channel composition are
  custom unaudited compositions (ephemeral ECDH + HKDF-SHA256 +
  encrypt-then-MAC), and complaint adjudication
  (`dkg.ComplaintSession`, dealer-reveal evidence with reveal
  caps) is wired over the transport: complaint/reveal broadcasts
  are judged at the coordinator and independently at every
  endpoint, so a recipient falsely claiming a bad share is
  exposed by the dealer's valid reveal and a dealer that cannot
  or will not reveal a valid share is named, and
  all-participant verdict-digest agreement gates finalization:
  each participant broadcasts a digest binding the session, the
  round 1 commitments set, and the adjudication transcript it
  judged (complaints filed, reveals, verdicts, cap/abort
  outcome), and an endpoint finalizes only when every digest
  equals its own, so a broadcast delivered to only some
  participants blocks everyone fail-closed instead of splitting
  verdicts. What remains: agreement proves the same transcript
  view, not private delivery; a participant withholding its
  verdict digest blocks finalization for everyone, and griefing
  complaints up to the reveal cap force a restart; and there is
  no dropout recovery. Even in the core, a valid reveal proves the dealer can
  produce the promised share and makes the recipient whole; it
  does not prove what the dealer originally sent privately, so a
  dealer that first withheld a share and then reveals it is
  indistinguishable from a false complainant without signed
  round 2 evidence. A failed
  DKG restarts from scratch with fresh polynomials and ephemeral
  keys. The dealer path in `frost.py` remains for comparison and
  still knows the group secret; never use it for keys that protect
  value. Seeded/injected DKG or transport material is test-only:
  anyone holding the seed can recompute every share.
- **Custom prototype crypto, not audited, not for production.**
  Production means an audited FROST implementation (RFC 9591
  ciphersuite) with its DKG, real transport, constant-time
  arithmetic, and reviewed nonce generation. The affine pure-Python
  arithmetic here is neither constant-time nor fast.
- **Authenticated transport over loopback-proven TCP framing, not
  a production deployment.** `auth_transport.py` now builds the
  authentication `coordinator.py` assumed: pinned identity roster,
  mutual transcript-signing handshake, and sequenced
  encrypt-then-MAC channels whose sender id comes from the
  handshake, proven end-to-end on a full signing session, a full
  normal 5-of-7 DKG, a full normal 5-of-7 attestation v2 evidence
  round, and a full normal 5-of-7 outcome announcement/signing
  round through an adversarial emulated relay.
  `socket_transport.py` now carries the same flights and frames
  over real TCP — length-prefixed framing with a strict maximum,
  exact reads/writes over partial/coalesced segments, whole-frame
  deadlines, fail-closed teardown — proven on loopback
  (127.0.0.1, ephemeral ports) including full normal 5-of-7
  signing, DKG, evidence, and outcome sessions over sockets (the
  DKG including complaint/reveal and verdict-digest broadcasts;
  one complaint, one evidence commitment, and one outcome
  partial frame byte-flipped in transit by the proxy, each
  rejected fail-closed and recovered by honest retransmission)
  and a byte-flipping/replaying proxy. But this is still not
  production transport:
  no TLS or Noise, no connection management beyond
  deadlines, close, manual reconnection of a closed
  `connect`-created connection (`reconnect()`: fresh handshake
  to the same pinned peer, new keys and restarted sequences,
  nothing resent automatically, pre-failure delivery
  ambiguous; plus the opt-in bounded caller-driven
  `reconnect_with_backoff(...)` retrying that attempt with a
  deterministic capped exponential delay schedule, each
  attempt a full fresh pinned handshake an impersonator just
  fails; no background thread, no automatic reconnection on
  send/receive failure,
  pooling only as the opt-in caller-driven `SocketConnectionPool`
  (bounded idle connections per pinned peer, optional idle expiry,
  exclusive checkout; closed/buffered-message/expired connections
  discarded, never pooled; no background thread, and a health-check
  ping on checkout only when the caller opts in with
  `health_check_timeout` -- each idle candidate is then pinged
  before handout and discarded/replaced on failure or on buffering
  an application message, but the peer must be servicing
  `receive_message()`/`ping()` to pong, so a busy-but-alive peer can
  false-positive and lose its healthy idle connection; without the
  opt-in liveness is unproven and a stale connection may fail
  fail-closed on first use for the caller to discard and retry; no
  automatic reconnection or replacement of a checked-out
  connection; borrowers share one
  authenticated session -- sequences, session keys, retained last
  frame, and counters carry over -- so pool only within one
  trust/application context), no session resumption/replay,
  and accepted/directly constructed
  connections cannot reconnect), and opt-in TCP
  keepalive (`keepalive=True` for OS-default tuning or a tuned
  `(idle_seconds, interval_seconds, probe_count)` tuple where
  the platform exposes `TCP_KEEPIDLE`/`TCP_KEEPINTVL`/
  `TCP_KEEPCNT`, refused rather than silently downgraded where
  it does not; default off, kernel probes only, dead-peer
  detection only after idle + interval x probe_count),
  heartbeat only as a manual primitive (`ping()`: authenticated
  ping/pong under one overall deadline, auto-ponged by a peer
  servicing `receive_message()` / `ping()`, application
  messages arriving during the ping buffered FIFO; no
  automatic/background heartbeat, no liveness guarantee, a
  busy-but-alive peer can false-positive a timeout and a failed
  ping closes the connection; never mid-adapter-round),
  retransmission only as a manual last-frame primitive
  (`resend_last_frame()` rewrites the exact bytes of the last
  frame sent, retained immutably by `SocketConnection` and
  dropped on `close()`; no ACK/NACK protocol, no automatic
  retransmission, no multi-frame buffer -- resend before the
  next message, it cannot fill an earlier sequence gap, and
  resending an accepted frame is a replay the peer rejects
  undisturbed), junk-frame
  limiting only as two opt-in limits -- a
  consecutive-rejected-frame budget
  (`max_consecutive_rejected_frames`) and a sliding time-window
  rate limit (`rejected_frame_rate_limit=(max_rejected_frames,
  window_seconds)`), both defaulting to unlimited; adapter
  callers must report verdicts via
  `record_frame_rejected`/`record_frame_accepted` for frames to
  count toward either limit -- beyond the frame-size cap and
  read deadline, no
  multi-machine or hostile-network testing beyond loopback, and
  the composition is custom and unaudited (ephemeral ECDH +
  HKDF-SHA256 + HMAC keystream/MAC + BIP340 transcript signatures,
  pure Python, not constant-time); production needs an audited
  transport. Identity key provisioning and revocation are
  deployment work: the roster is pinned in code here, rotation
  certificates (`roster_rotation.py`) hand an id to a fresh key
  with both keys signing and endpoints adopt them only between
  sessions, but a compromised identity key can rotate to the
  attacker just as validly -- it is that participant until the
  roster is re-pinned out of band. Adoption is durable only for
  endpoints that opt into the roster-state store
  (`roster_state.py`, persisted before it takes effect and
  re-verified from genesis on restore); without it adoption is
  in-memory only and an endpoint rolled back to pre-rotation
  state revives the pre-rotation roster. With the store plus
  the separately kept monotonic anchor (`roster_anchor.py`),
  rolling the store file alone back is detected on restore and
  the current chain can be re-imported from any honest peer;
  rolling back both files, or every peer, remains undetectable
  without a truly external witness (still post-v1.0). The
  application adapters take that durable endpoint directly
  (`endpoint=`), so an adopted rotation is what real sessions
  run under; a quarantined endpoint refuses adapter
  construction until it recovers, and one live adapter per
  endpoint is enforced by an in-process claim (released by the
  adapter's `close()` or by dropping it), and the durable
  store/anchor files themselves are owned cross-process from
  open/create until the endpoint/store/anchor is closed or
  dropped or the process exits, so a second process opening
  them fails closed (advisory flock: cooperating processes
  only, no NFS/multi-host exclusion).
  The DKG session
  layer (`dkg_transport.py`) is now wired over these channels, but
  `coordinator.py` and `dkg_transport.py` themselves still trust
  the authenticated sender id they are handed — the adapters are
  what make that id handshake-derived instead of caller-asserted.
  All coordinators are single points for liveness, not safety: the
  signing and outcome coordinators hold only public data and
  partials, never shares or nonce secrets, so they cannot forge a
  signature, a partial, or an outcome, and the DKG coordinator
  holds public round 1 data and share wire hashes, never a
  transport secret, share, or polynomial, so it cannot decrypt a
  share or forge a contribution; any of them can stall or censor
  a session. The outcome signing request carries the policy
  inputs each participant verifies evidence against; a deployment
  participant must check them against its own authoritative vault
  state and wall clock rather than trusting the coordinator's
  values. Participants must verify the round-2 digest and
  their own published commitment before signing, and the DKG
  transcript (including their own published commitment) before
  producing shares (the participant endpoints do), and recovery
  from a stalled/aborted/expired session is a fresh session with
  fresh nonce pairs or fresh DKG polynomials, never reuse of a
  published commitment. Coordinator and participant state is
  in-memory only, and DKG verdict-digest agreement is
  all-participant, so a withheld digest blocks finalization
  (abort/restart; no dropout recovery).
- **Attestation v2 is price evidence; distributed signing is over
  authenticated channels.** `sign_attestation_v2` in
  `attestation_v2.py` remains the in-process path over a collected
  setup holding every share; the evidence adapter in
  `auth_transport.py` is the distributed path (each selected signer
  holds only its own share, independently prepares the exact
  unsigned attestation, and partials travel only on
  handshake-authenticated channels), subject to every transport /
  custom-composition / identity-provisioning limit above.
  A verified v2 attestation still unlocks no CET by itself: the
  outcome attestation (`outcome_v2.py`) is a separate signed
  object, now also wired over the same channels by the outcome
  adapter, and its designated-set liveness tradeoff is unchanged
  by either wiring. The verifier also judges
  freshness/breaker/maturity/quorum against caller-supplied state
  and checks the price domain only when `P0` is supplied; it does
  not fetch prices or recompute the TWAP.
- **Outcome v2: designated signer set, durable burns opt-in.**
  Because FROST binding factors commit to the exact commitment list,
  `R_m` is only derivable pre-funding for a fixed signer set, so each
  tier announcement designates exactly `t` signers and only that
  set can sign the outcome — price evidence keeps any-`t`-of-7
  flexibility, outcome signing does not, and an unavailable
  designated signer strands that tier's grid (another tier's grid
  or the refund path remains). Production must choose between this
  liveness trade, subset-indexed announcements/CET grids, or another
  threshold-DLC construction. The in-process state object still
  holds every designated signer's nonce pairs in one process; the
  outcome adapter in `auth_transport.py` is the distributed path
  (each designated signer holds only its own share and pairs, the
  coordinator only public data), subject to every transport /
  custom-composition / identity-provisioning limit above. Burns
  are durable only when the caller opts into the burn store
  (per-announcement in-process, per-signer in the adapter;
  `burn_store_path` / `restore_outcome_v2_state`): then the nonce
  burn is fsynced before any partial exists, the release record is
  fsynced before the outcome is returned, racing signers serialize
  on an advisory lock, and a restart re-releases byte-identically,
  refuses conflicting outcomes, and keeps a step burned without a
  release burned. Without the store, burns are in-memory only and a
  restart forgets them -- in the adapter that means a restarted
  participant must never be re-supplied the same nonce pairs
  without its burn record. Remaining honest limits of the store: its
  checksum is tamper detection, not authentication — a writer who
  recomputes it, or restores an older valid store file, can roll
  burns back undetectably from the file alone (the generation
  counter and a live state's monotonic merge only help callers who
  remember/compare; the store directory's write access is part of
  the security boundary, as in Phase 1; the filesystem checks
  above narrow who can substitute the file but do not close it:
  the flock is advisory, same-user direct edit/replacement,
  check-then-use races, sticky-directory name
  confidentiality/squatting denial of service, a stale hard
  link/copy left by an atomic-replace write, and NFS remain) —
  and a crash between the
  burn write and the release write strands that step burned with
  no outcome to re-release (deliberate fail-closed liveness cost).
  The fallback outcome records `cet_locktime = maturity_at + 72h`,
  enforced by the fallback CET's `nLockTime`, not by the signature;
  the stress tier remains a booking/policy rule, not an L1 gate.
- **Nonce freshness is load-bearing.** Two partial signatures under
  one nonce pair leak the signer's share, the same burn rule as
  Phase 1. Because binding factors depend on the message, `R`
  differs per message: a threshold outcome attestation needs a fresh
  nonce pair per signer per outcome step, and price-evidence signing
  (§5.3) needs its own fresh pairs, never shared with an outcome
  session (spec §5.1 note). The API enforces single use per `Signer`
  object and, with the durable burn store, across restarts of the
  outcome signer; price-evidence nonce freshness across restarts
  remains the deployment's duty.

Signet/test design only — no mainnet, no real funds, no token.

## Audit remediation 2026-12-17 (v3)

New modules, each carrying its own honest limits in the docstring:

- `price_consensus.py` — Round 0 before FROST (B-07/AUD-02):
  deterministic 1-minute candle grid (gaps refused, never
  interpolated), identity-signed proposals binding session, price in
  cents and samples hash, coherence band (10 bps default, policy not
  measurement), lower median, `evidence_root` over the signed
  proposals, exportable equivocation proofs, and a quorum
  certificate of single acceptances — because a deterministic median
  per view is not agreement across views.
- `attestation_v3.py` — two tier keys (normal 5-of-7, stress 6-of-7;
  no 4-of-7 key exists to fund under, AUD-04), signed
  `session_id`/`evidence_root`, quorum certificate required before
  any partial, and `verify_entry_price` (B-03: P0 must match the
  pinned canonical set's fresh Round 0 price, exact by default).
  In-process signer here; the distributed path is
  `round0_transport.py` below.
- `evidence_burn_store.py` — durable single-use burns for Round 0
  acceptances, nonce commitments and one outcome per vault/tier
  across subset grids, with an optional separate anchor. Rolling
  back store and anchor together still un-burns; no external witness
  is claimed. Evidence nonces were already fresh `secrets` pairs
  consumed in memory — the live restart risk was decision reuse.
- `subset_coverage.py` — exact subset combinatorics (AUD-03): real
  5-of-7 needs all 21 grids and 6-of-7 all 7 (8,428 CETs per v3
  vault); one-failure normal coverage is 4 grids; 6-of-7 tolerating
  two failures is impossible. Proven by enumerating failure sets.
  The per-vault DKG-nonce route is a named conjecture, not code; a
  nonce shared across vaults in an epoch would leak the group secret
  by subtraction. `guarded_tailed_plan` priced the 603-outcome
  shapes at seven guard signatures per point without choosing; the
  decision (normal tier only, 21 subsets, five guard signatures per
  point, 601 distinct transactions) and the whole-bundle verifier
  are in `prototype/coverage/`. Wiring the announcements through
  the outcome and vault builders is not done here.
- `round0_transport.py` — Round 0 and the v3 fields over the
  authenticated channels (2026-12-17): proposals only on the
  proposer's own channel, the relayed set judged by each oracle
  (silent exclusion refused), burn-first acceptances, the signing
  offer re-derived and compared field for field, the distributed
  FROST session bound to the v3 message hash and Round 0 session
  id, the result verified whole. No v2 mode; downgrade refused,
  not negotiated. Coordinator replacement lives here too
  (2026-12-17): a pinned succession of coordinator identities --
  epoch 0 the primary (id 0), standbys further pinned keys holding
  no share, three epochs recommended (two failures tolerated, the
  5-of-7 tier's f = 2 budget), eight a sanity cap under the 600 s /
  180 s freshness bounds. The epoch is the authenticated identity's
  position in that order, never a wire field, and an oracle's epoch
  is monotonic, so a replaced coordinator is never spoken to again.
  No state passes between coordinators: oracles re-frame their
  identical signed proposal and burned acceptance, a set that would
  move the burned root is refused, the signer set freezes once a
  FROST participant exists, and that participant is minted at most
  once per session. Split brain is fail-closed by the burn plus
  quorum intersection -- at most no certificate that window, never
  two. Labelled local emulation: no live oracle set, no gossip on
  this coordinator path (peer gossip is `round0_gossip.py`, below), the
  succession order and standby addresses are deployment
  configuration nothing here checks, and the 10 bps band remains
  policy, not measured venue behaviour.
- `round0_socket.py` — those v3 sessions over real TCP sockets
  (2026-12-17), reusing `socket_transport.py` framing, deadlines,
  junk budgets and exact last-frame retransmission: proposals, set,
  acceptances, offer, the FROST signing session and the result on
  loopback connections, phase deadlines that drop a silent, slow,
  junky or disconnecting peer without stalling the quorum, and
  retry as identical-frame retransmission only (never re-signing,
  never re-burning). Tampered, duplicated, truncated,
  cross-session and v2-downgrade bytes are refused on the wire.
  Replacement is driven here as a fresh epoch per pinned identity
  (`ReplacingRound0Oracle`): a coordinator killed after the
  acceptances or after the FROST partials, silenced past a phase
  deadline, relaying a regression view, replaying another epoch's
  bytes, impersonated, splitting the views, or asking for a second
  partial under one nonce pair ends that epoch with the reason
  recorded, and the standby finishes the same session from the
  identical records -- the same aggregate signature when the
  partials were already signed. Still labelled local emulation:
  loopback, roles in threads of one process in the tests, no
  discovery, NAT or wide-area network, deadline numbers are policy
  not measurements, a tampered coordinator-to-oracle frame is
  recovered only by the next epoch (no acknowledgement wire), a
  view-splitting coordinator can still poison a window, and who
  runs a standby or keeps its key is not answered here.
- CET step selection is direct in cents in both Python copies
  (AUD-12): minimise `|price*10000 - P0*(5000+50k)|` exactly,
  midpoint ties to the even step -- checked identical to the Rust
  vault's `cet::nearest_step` in this same remediation.

Not fixed, stated plainly: pure-Python arithmetic is not
constant-time and no audited Rust FROST migration was done in this
round; DKG finalisation is still all-participant (one dropout forces
an abort/restart of the ceremony — liveness of setup, with
identifiable abort, not a safety break) and round-2 private shares
still carry no signed evidence of what was sent; the stress tier is
booking policy, not an L1 gate, and the real L1 threshold of a v3
vault is 5-of-7 in every regime.

## Negated nonce reuse keys on x (2026-12-18)

The v2 nonce-reuse checks compared whole encoded points (and, on the
secret side, exact scalar values), so a negated nonce point -- same
x-coordinate, flipped parity, the same scalar with a known sign --
passed them. Known-relation reuse across sessions is share-leak
material, so every reuse check in this area now keys on the
x-coordinate for public points (`frost._nonce_point_key`, applied
only after malformed encodings are refused) and on the canonical
scalar `min(k, n - k)` for secret values (`frost._nonce_scalar_key`,
the two scalars whose points share one x). Fixed at the origin and
in every sibling with the same defect: the announcement builder and
the strict announcement-dict parser in `outcome_v2.py`, the
coordinator's receive-time commitment check in `auth_transport.py`
(within one signer's submission and across signers, so a negated
submission is rejected identifiably instead of aborting the session
at announcement derivation), and the scalar distinctness checks for
announced, restored, participant and injected attestation nonce
pairs; freshly drawn pairs redraw on a canonical collision instead
of refusing. Audited and not changed, with the reason: the
single-session `frost.Signer`/`coordinator.py` path holds no
cross-session reuse check to fix (one pair, consumed once; a copied
or negated commitment there yields no partial without the scalar),
`attestation_v3.py` delegates its nonce pairs to the v2 check, and
the Phase 1 oracle in `../satd-oracle/attest.py` already compares
32-byte x-only nonce points. Proof: `tests/test_frost_negated_nonce.py`
(13 tests, its own secp256k1 oracle deriving `k*G` and `(n - k)*G`
without any production helper) plus one transport test -- 9 of those
cases failed on the previous code and all pass now; exact duplicates
stay refused and malformed encodings (bad prefix, `x >= p`, off-curve
x, wrong length) refuse as malformed. Honest residue, unchanged:
freshness across announcements, tiers, vaults and evidence signing
is still the caller's duty (one state object cannot see another's
nonces), and this is prototype Python, not an audited FROST
implementation. Signet/test design only: no mainnet, no real funds.

## Deployment configuration and node supervisor (2026-12-18)

`round0_node.py` closes the "no supervisor, no deployment
configuration" part of the transport residue, as labelled local
emulation. Measured before it was built: a `Round0Oracle`
constructed over a roster pinning an attacker's key under
coordinator id 0 (the transport checked consistency, never that it
was *the* roster), and an oracle restarted with a typo'd burn-store
path signed a second, different proposal for the same session, both
verifying -- self-equivocation manufactured by a path. Now the
trust anchor is one configuration digest the operator pins out of
band; the file is untrusted strict JSON (exact fields, no duplicate
keys, floats or constants) covering roster, succession, tier group
parameters, endpoints, paths and policy, all validated fail-closed
before any socket exists (roster exactly oracles 1..7 plus the
succession, v3 thresholds and oracle-set check, loopback endpoints
only, absolute distinct non-symlink paths, owner-only key file whose
identity key is the pinned key and whose FROST shares pass Feldman,
existing burn store opening cleanly against its anchor). A
supervisor high-water file refuses old generations even re-pinned,
same-generation forks, any change to the identity part or the
store/anchor paths across generations, and a store lost after the
node started. The supervisor owns one child process per session job
(the job carries no pins), refuses a second live copy (the child
also holds a non-blocking lock beside the store), and can stop,
kill and restart it. Proof: `tests/test_round0_node.py` --
divergent, forged, malformed and wrong-key configurations never
produce a process; a node SIGKILLed mid-epoch and restarted with a
revised candle re-offers the identical signed proposal and finishes
the session (tier signature and evidence root recomputed
independently, no equivocation, one nonce burn); a node killed
after the durable FROST mint refuses to re-mint on restart, the
burned commitment unchanged and no signing connection made. Honest
residue, unchanged in kind: loopback only -- no discovery, no
gossip, no NAT, no live network, static addresses whose agreement
and digest distribution are operator work; roster-rotation
certificates are not wired into the node; rolling back supervisor
state, store and anchor together still un-commits what they jointly
recorded (unkeyed checksums); no scheduler or automatic restart
policy. Signet/test design only: no mainnet, no real funds.

## Authenticated peer gossip (2026-12-18)

`round0_gossip.py` closes the "no gossip" part of the transport
residue, as labelled local emulation; the paragraph above now reads
"no discovery, gossip not yet wired into the node" in substance.
Measured before it was built: with seven signed proposals in
existence, a coordinator-relayed set silently missing oracle 7
recomputed to a different evidence root and a price 250 cents
lower, with no channel on which the missing record could arrive,
and an oracle shown one of 7's two signed proposals saw no
equivocation at all. Now oracles 1..7 -- never coordinators, never
strangers; open discovery is refused as design, since the roster
is pinned -- exchange proposals and acceptances over the existing
mutually authenticated channels: sorted-inventory anti-entropy
(one exchange moves both stores toward their union, so a node that
missed everything converges from any peer), every record verified
under the pinned keys before storage and only the verified store
ever sent, at most two different records per oracle per kind (28
per session, so longer inventories are flood), re-signatures
converging on the smallest signature because the evidence root
commits to signature bytes, equivocation and double-acceptance
evidence derived locally, and per-peer frame/malformed/invalid
budgets that close only the flooding channel. Judging is the one
shared path (`Round0Oracle.judge_proposal_set`, burn included);
`missing_proposal_oracle_ids` makes completeness explicit instead
of silent, and when to stop waiting for a silent oracle is a
liveness policy this module exposes rather than decides. Proof:
`tests/test_round0_gossip.py` -- a bare path 1-2-...-7 with no
coordinator at all converges, judges to the test's own median and
independently recomputed root, and gossips a verifying quorum
certificate; omission healed, equivocation and double acceptance
propagated, replay/forged/off-session/off-roster refused, flood
contained. Honest residue: in-memory channels in the tests --
gossip sockets and wiring endpoints into `round0_node.py`'s pinned
configuration are the next slice; no NAT, DNS, wide-area latency
or independent machines; the store is in-memory per session;
budget numbers are policy, not measurements. Signet/test design
only: no mainnet, no real funds.

## Gossip sockets and node wiring (2026-12-18)

`round0_gossip_socket.py` plus `round0_node.py` version 2 close the
"gossip sockets and node wiring" residue named above, as labelled
local emulation. Measured before it was built: `GossipNode` reset a
peer's flood counters on re-handshake (6 spent frames came back as
0), so the moment reconnects existed every budget would have been
infinite; counters are now per peer per session and the driver bans
a budget-exhausted peer for the session, redial and inbound alike.
The driver listens, dials only configured oracle peers (lower id
dials, retries inside the window), refuses an unconfigured pinned
oracle before the response flight, caps handshake attempts and
pending handshakes, refuses a cadence that could spend a frame
budget on honest inventories, and ends early only when the set is
complete *and* quiet for several inventory rounds. Byte-identical
duplicates of verified records are no longer re-verified (one
pure-Python verification is about half a CPU second; records frames
cross in flight). Version 2 configuration puts the gossip listen
address, peers and window/quiet/interval inside the operator's
digest, loopback and distinct from every epoch endpoint; version 1
is unchanged. The liveness policy, decided in the node: only a
complete set is judged and burned from gossip, before any
coordinator is contacted, so an omitted or shopped relayed set is
refused against the burned root and a complete set with no coherent
quorum ends the session rather than letting a coordinator shop a
subset; an incomplete window burns nothing and the coordinator path
proceeds as version 1, missing ids logged. Proof:
`tests/test_round0_gossip_socket.py` -- a path of real
sockets converges and judging agrees on the independently
recomputed root and median, the omitted proposal arrives, an
equivocation is detected between nodes and excluded, unconfigured,
coordinator and stranger get no channel, junk exhaustion bans,
silent peers cost the window not a hang; and seven real node
processes on a gossip path complete gossip and attest (bip340 and
root checked independently), while a coordinator relaying 1..6 to
nodes that hold all seven gets no acceptance at all -- the price
250 cents lower is unsignable by them, the epoch is lost instead.
Honest residue: loopback on one machine, no NAT, DNS, wide-area
latency or independent machines; peers must configure each other;
the store is in-memory per session; acceptances are still collected
by the coordinator, and gossip cannot relay evidence into one, so a
coordinator that omits loses the epoch instead of being forced;
window, quiet and cap numbers are policy, and an equivocation
arriving after the quiet burn can still cost that window. Signet/
test design only: no mainnet, no real funds.

## Acceptance gossip (2026-12-18)

The "acceptances are still collected by the coordinator" residue
above is closed for evidence a node can reach, as labelled local
emulation. Measured before it was built: with seven acceptances in
existence, a coordinator hiding oracle 7's rival-root acceptance
got its signing offer accepted (the certificate check refuses that
set only with the record in hand), and one presenting 4 of 7 left
an oracle unable to tell a quorum existed
(`no_quorum_certificate: 4 acceptances of this root, need 5`).
Now version 2 judging happens inside the gossip window, the first
time the proposal set is complete and quiet; the burned acceptance
enters the store and the same window, connections intact, runs on
until a threshold of verified acceptances of the burned root is in
hand and quiet, or it ends. Learned records are persisted beside
the burn (claims only grow; the store refuses a shrinking list),
re-served after a restart, and the coordinator's offer is judged
against the union of held and presented records -- so a hidden
double acceptance refuses the offer and suppressed records still
count. Two defects measured under shared-CPU load were fixed with
it: a channel closed by its reader mid-mint crashed the window
with a `TypeError`, and one timed-out framed read cut a link
permanently because the dialler had returned; plain socket loss
now redials inside the window, counters and bans intact. Proof:
`tests/test_round0_acceptance_gossip.py` -- five oracles on a real
loopback TCP path converge a threshold of acceptances with no
coordinator (root recomputed and signatures checked with bip340 in
the test), both measured coordinator attacks replayed and refused
or healed, forged/off-session/oversized batches keep nothing,
replay is idempotent, evidence survives restart, invalid
acceptances spend the sender's budget and reconnecting refunds
nothing. Honest residue: loopback on one machine, no NAT, DNS,
wide-area latency or independent machines; gossip proves a quorum
in hand, never that no double acceptance exists anywhere; a set
complete but never quiet is judged after the window with its
acceptance reaching no peer; the proposal store is still in-memory
per session; a coordinator withholding the offer entirely still
loses the epoch, because the FROST session itself needs one;
window, quiet and cap numbers are policy. Signet/test design only:
no mainnet, no real funds.

## Durable proposal store (2026-12-18)

The "proposal store in-memory per session" residue above is closed
for the wired node, and with it most of "a set complete but never
quiet reaches no peer". Measured before it was built: a node holding
all seven proposals plus oracle 7's equivocating second record
restarted, by the node seeding of the day, with exactly one proposal
-- its own -- missing (2, 3, 4, 5, 6, 7) and the equivocation proof
gone, because acceptances learned from peers were persisted beside
the burn and proposals were not. Now verified proposals take the
same road as acceptances, in the same burn-store file so the burn
and the evidence around it are not separable by restoring one file
without the other: at most two claims per oracle, smallest signature
each, claims only growing (the store refuses a shrinking list by
unsigned claim), a forged, foreign or oversize record refusing its
whole batch, and the window persisting every inventory change as it
lands -- before quiet counts it, a write failure ending the window
loudly instead of gossiping on in the belief that evidence was kept
-- so a crash mid-window loses at most the frame in flight. Restore
re-verifies every record under the pinned keys for that session and
window and demands the one bounded form the writer produces: a
tampered price with the unkeyed checksum and anchor fixed, a foreign
session, or a third claim per oracle all refuse construction. One
seeding path (`node_for_oracle`) puts own and learned records alike
into the next run's first inventory, so a set complete but never
quiet, judged after the window with its acceptance reaching no peer
in that run, is re-announced whole after a restart. `sources` was
the one unbounded proposal field, so the single verifier now caps a
proposal at 4,096 canonical bytes (an honest one measured 472;
policy, with headroom) -- gossip ingest, judging and disk restore
cannot disagree about which records exist, and a session store is
at most 14 such records. Proof:
`tests/test_round0_proposal_store.py` -- restart re-serves the
complete set and the equivocation proof to a peer holding only its
own record; the never-quiet set and its burned acceptance let a peer
that never saw oracle 7 judge the identical, independently
recomputed root after restart; the window hook persists each change
and a broken store ends the window; tampered, foreign and
over-bounded disk refuse; batches are whole, capped and never
shrink; re-signatures converge on disk; an oversize proposal is
invalid everywhere. Honest residue: loopback on one machine, no NAT,
DNS, wide-area latency or independent machines; nothing restarts a
node on its own, and a session whose freshness has passed is not
healed by remembering it; a driver built without the persist
callback, or a caller that skips `persist_node_store`, still keeps
evidence in memory only; the frame in flight at a crash is lost;
rolling back store and anchor together still un-learns, the burn
store's recorded limit; gossip proves a quorum in hand, never that
no double acceptance exists anywhere; a coordinator withholding the
offer entirely still loses the epoch; window, quiet and cap numbers
are policy. Signet/test design only: no mainnet, no real funds.

## Mandatory durable gossip driver (2026-12-18)

The "a driver built without the persist callback still keeps
evidence in memory only" residue above is closed by removing the
callback, not by documenting it harder. Measured before: a driver
built without the optional `persist` callback held three proposals
and an equivocation proof, ran its window with no error, and
restarted with one proposal and no proof; a no-op callback was
accepted just as silently. Now `SocketGossipNode` takes the node's
own `Round0Oracle` as a required keyword -- whose burn store was
already mandatory -- and persists through it itself: a missing,
impostor, other-oracle or foreign-session oracle is refused by name
at construction, the seeded store is made durable before the
listener binds, records added between construction and the window
are a change to persist rather than a trusted starting snapshot,
and every verified change is durable before quiet counts it or any
frame carrying it is sent. A store failure ends the window with the
evidence unannounced; there is no volatile mode to opt into. One
old check was measured vacuous on the way: its 30-second window at
a 0.05-second interval refused at the inventory-budget check before
the broken callback could matter, so it now breaks a real burn
store inside a window the budget allows. Proof:
`tests/test_round0_proposal_store.py` -- refusal by name for every
impostor, seeded evidence on disk at construction (the store file
parsed in the test, signatures checked with bip340) and re-served
with its proof after restart, a broken store refusing construction
and refusing the window before the configured peer even connects.
Honest residue: a bare `GossipNode` driven by hand over in-memory
channels is still the protocol's working set, which is what the
protocol checks use it as; nothing restarts a node on its own --
process supervision is deployment work, and a session whose
freshness has passed is not healed by remembering it; the frame in
flight at a crash is lost until a peer re-gossips it in a later
window; rolling back store and anchor together still un-learns;
loopback on one machine, no NAT, DNS, wide-area latency or
independent machines; window, quiet and cap numbers are policy.
Signet/test design only: no mainnet, no real funds.

## Automatic node restart (2026-12-18)

The "nothing restarts a node on its own -- process supervision is
deployment work" residue above is closed for the wired node, in
labelled loopback emulation. Measured before: a version 2 node
SIGKILLed with its proposal durable was still dead three seconds
later -- same pid, no result, nobody whose job it was; the durable
store made a restart safe and nothing performed one. Now
`NodeSupervisor.run_supervised` owns one job on a named policy, and
the classification is the child's own atomic result file, never an
exit-code guess: no result is a crash (signal, OOM, fatal exit --
every outcome the child can declare writes one) and restarts with
capped exponential backoff up to a finite cap, after which a crash
loop stops and declares itself instead of spinning; a declared
failure is never restarted, because the child already exhausted
its own retries and deadlines and the identical job would re-read
the identical refusal; a result already written wins over a signal
landing after it; and an operator stop is intent, not a crash, even
mid-backoff. Every restart is a full `start` -- pins, high-water
mark and burn store re-validated before any socket -- so a store
corrupted between crash and restart is a declared refusal with the
corrupted bytes untouched, never a clean slate, and the
single-copy lock means a rival copy that took the identity during
backoff is met and declared, not raced. Proof:
`tests/test_round0_supervision.py` -- the policy loop against a
scripted child (real spawns and signals, real pinned configuration
re-validated each attempt, injected sleep so backoff is asserted
not waited out): capped delays, the loop cap, declared endings,
corruption, stops, unbounded policies unspellable; and a real node
process killed mid-gossip-window, restarted by nobody but the
supervisor, judged from the burn-store file parsed in the test with
every signature checked under bip340 and from the peer's store --
exactly the seeded equivocation proof, what the first life learned,
and a record the peer gained only while the node was down, which
only re-gossip could deliver, with the one durable proposal
identical across both lives despite a revised candle in the job.
Honest residue: loopback on one machine, no NAT, DNS, wide-area
latency or independent machines; nothing schedules the next
session, watches a node alive yet hung (the child's own windows
and deadlines are that bound), or survives the supervisor itself
dying -- a supervisor of the supervisor is the operating system's
job; a declared transient failure (every pinned coordinator
unreachable) ends the job rather than being retried on a guess,
and a session whose freshness has passed is not healed by
restarting it; a kill landing exactly inside a store write is the
burn store's atomic-replace claim, not separately timed here;
rolling back store and anchor together still un-learns; restart,
window, quiet and cap numbers are policy. Signet/test design only:
no mainnet, no real funds.

## Watchdog for a live but stuck node (2026-12-18)

The "watches a node alive yet hung" residue above is closed for the
wired node, in labelled loopback emulation. Measured before: a
supervised child that simply hung was still running four seconds
later -- one spawn, no result, supervision not returned -- and only
a manual SIGKILL let the restart policy act. Now the child
checkpoints progress atomically (per-spawn token, pid, advancing
sequence, stage, no timestamp) only from the thread doing the work
-- gossip rounds, coordinator waits sliced by `retry_wait` with the
result deadline unchanged, epoch and connection steps -- never from
a timer thread, so a hung main thread cannot look alive and moving
reader threads cannot beat for it; the supervisor reads only its
own monotonic clock, and a previous life's file, wrong token or
pid, replayed sequence or torn write are all "no progress". The
derived stall deadline is the longest legitimate checkpoint gap in
the pinned policy (one handshake at five io timeouts, a coordinator
wait plus a frame each way, or a gossip interval plus one peer's
send) plus 60 seconds of pure-Python crypto and shared-CPU slack --
135 seconds at the default socket policy -- so derived numbers
never kill legitimate slow work, at the stated price of detecting a
hang in minutes; an explicit deadline is the operator's own claim,
and `watchdog=None` is an explicit unwatched choice. Checkpoints
are throttled to one fsynced write per 0.25 seconds per stage
(measured: 200 forced atomic writes in 82 ms, 10,000 throttled
calls in 9 ms). A stuck child gets SIGTERM, a grace, then SIGKILL,
and re-enters the existing restart policy whole: full re-validation
of pins, high-water mark and burn store before any socket, the same
finite cap, a hang loop declared with its watchdog events, operator
intent and declared endings never restarted, and a child that
declared a result then hangs on the way out killed after the grace
with the declaration standing. Proof:
`tests/test_round0_watchdog.py` -- a scripted child (hang, hang
loop, slow-but-moving never killed, forged/replayed/torn
checkpoints, SIGTERM ignored, declared-then-hung, corrupted store
refusing the restart, bad numbers refused, derived deadline checked
against the pinned policy) and a real node frozen with SIGSTOP
mid-gossip while holding the lock, killed by nobody but the
watchdog, restarted, and judged from the burn-store file with
signatures checked: exactly one proposal across both lives. Honest
residue: loopback on one machine; no next-session scheduler; the
supervisor does not survive its own death; an explicit stall
deadline below the legitimate gaps will kill slow honest work; a
hang inside one checkpoint gap shorter than the deadline is the
child's own deadlines' bound; a same-user local process reading the
token from the child's environment can forge checkpoints -- liveness
on one operator's machine, not a security boundary; watchdog
numbers are policy, not measurements. Signet/test design only: no
mainnet, no real funds.

## Next-session scheduler (2026-12-18)

The "no next-session scheduler" residue above is closed for the one
published recurring cadence, in labelled local emulation
(`session_scheduler.py`). Measured before: supervision restarted a
crashed or stuck job but the operator was the cadence, and the only
window derivation anchored to the minute the caller woke up -- oracles
waking at `T+59` and `T+61` derived windows 60 seconds apart, two
sessions by construction, so an honest set that woke across a minute
boundary could not meet. The grid is reused, not reinvented: roll
checks every 600 seconds, offset per vault by a whole minute from the
vault id (`stress_twap`, DECISIONS.md section 5), a slot identified by
its `twap_end`, window length (3600/900) still selected by the
within-hour move and both windows ending at the slot. Derived numbers:
a slot opens 60 seconds after `twap_end` (one candle period, absorbing
a clock up to 60 seconds fast); the latest start is freshness minus a
60-second reserve, one default socket phase deadline -- `twap_end+540`
normal (600-second freshness), `twap_end+120` stress (180) -- a
480-second normal join window, 60 seconds for stress (on-time-only is
arithmetic, not a softened choice), and a normal slot abandoned before
the next window ends, so slots never queue. The reserve is a policy
floor, not a completion guarantee; the verifier's freshness check
still refuses a late attestation. A late node joins the current slot
if joinable, missed slots are counted and skipped, never backfilled; a
clock wrong beyond the join window derives a different session id the
transport cannot mix, and no trusted time is claimed.
`validate_job_window` refuses an off-grid, unpublished-span, early or
late roll check before any socket -- every extra session is an extra
proposal an oracle can be made to sign -- and refuses settlement,
maturity, entry and default by name, because those are event times
nobody put on a grid. The driver owns cadence only: injected clock,
sleep sliced at 60 seconds so a suspend or clock step is noticed and
a stale slot skipped rather than run late, and a `run_slot` callback
that in deployment builds the job and hands it to
`NodeSupervisor.run_supervised`, so watchdog and restart policy apply
inside every slot unchanged. A slot is recorded resolved only after
the callback returns, in an atomic size-capped state file; a scheduler
dying mid-session retries the identical slot while joinable (the burn
store makes the same proposal travel), a declared failure is not
retried in-slot, and corrupted, foreign-vault, oversized or future
state refuses startup instead of resetting. Speed, measured on shared
CPU: `next_session` about 15-33 microseconds per call and the same
order across a decade-long sleep (O(1), missed slots are arithmetic),
`validate_job_window` about 21 microseconds, 10,000 fake-clock slots
in 432 ms, and a 10 MB state file refused in 0.21 ms by size before a
byte is read (57.8 ms when it was read first -- fixed). Proof:
`tests/test_session_scheduler.py`, 17 tests judged against the
published constants imported from their homes. Honest residue: one
vault's stream per scheduler (the node has no configured vault list;
multiplexing colliding slots is named, not solved); no price data is
fetched, so the job builder remains the caller's; the scheduler does
not survive its own death beyond the state file; the checksum is
unkeyed, the burn store's recorded limit; session duration on a real
network is unmeasured, so the reserve is policy. Signet/test design
only: no mainnet, no real funds.

## Scheduler wired to the supervisor (2026-12-18)

The "job builder remains the caller's" residue above is closed
(`scheduled_node.py`): a slot becomes a job by derivation only --
two exact hours of closed 1-minute median closes from the existing
venue fetcher (close-instant stamps converted to candle opens, gaps,
contests, duplicates and thin minutes refused in the reference hour
as much as the attested one), window and breaker from
`stress_twap.select_attested_price` alone, tier following the breaker
(a shortened window is not the stress tier), sources kept in every
attested minute, and the clock re-read after the fetch so a slot
whose data selects the 900-second window too late is a declared
failure, never a silent fall back to 3600 seconds. One slot, one
durable job, published without overwriting and reused verbatim on a
retry after whole re-validation: rebuilding after a death could
select a different window or tier from revised candles, a second
session for one slot against a possibly burned proposal, so a
malformed or forged existing job refuses the slot unrepaired.
Supervision then runs that job unchanged; a builder refusal is a
declared outcome and the cadence continues. Measured on shared CPU:
job build about 0.64 ms with an injected series, a 1,040,000-row
fetcher answer refused by length in about 0.007 ms, a 32 MiB job
refused by size in about 0.02 ms (the node's strict JSON reader read
it whole first, about 22 ms -- fixed to stat first). Proof:
`tests/test_scheduled_node.py`, 13 tests, jobs recomputed
independently from the raw series and one real supervisor restarting
a killed scripted child on the derived job, which the node's own
loader accepts. Honest residue: nodes fetch independently, so near
a 20% boundary honest nodes can select different windows or tiers
and find no quorum in either session -- agreeing the window before
proposing is named, not solved, and the failure direction is
silence; no live venue fetch is exercised by the tests; one vault
per scheduler, unkeyed local files and the scheduler's own death are
inherited. Signet/test design only: no mainnet, no real funds.
