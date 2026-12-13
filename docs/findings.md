# Findings and remediation

Severity scale: Critical / High / Medium / Low / Informational.
Every finding cites the pinned source
(`0085a1ff885d6a446369cf73a4430f75af22be55`) and, where applicable, the
harness case that pins the behaviour. No Critical or High finding was
established.

## F-01 (Low) Transaction field order is not required to be canonical
`STTx::STTx(SerialIter&)` (`src/libxrpl/protocol/STTx.cpp:97`) calls
`STObject::set` with the default `requireCanonicalOrder = false`, while
`TMValidation` requires canonical order precisely so that re-encoded
bytes cannot defeat hash-based suppression
(`src/xrpld/overlay/detail/PeerImp.cpp:2437` region). For transactions
the ID is computed from the parsed object, so re-encoding does not mint
a second ID; the residual risk is inconsistent byte-level identity
across relay paths that hash raw bytes. Harness: OB-02 vs OB-03, CS-10.
Remediation: document the asymmetry at the `STTx` constructor, or
require canonical order for peer-relayed transactions behind an
amendment-style gate so mixed-version relay is not broken silently.

## F-02 (Low) Duplicate-field check runs after full object parse
`STObject::set` (`src/libxrpl/protocol/STObject.cpp`) detects duplicate
fields only after consuming the whole object (sorted-field adjacency
check), so a 1 MiB transaction of repeated fields is fully deserialized
before rejection. The size cap (1 MiB) and depth cap (10) bound the
work, and the sender is charged `feeInvalidData`, so impact is limited
to bounded CPU. Harness: OB-04, TX-03/TX-04.
Remediation: optionally fail fast when a field code repeats during the
parse loop (the previous-field code is already tracked when canonical
order is required; tracking a seen-set is O(fields)).

## F-03 (Low) Proposal preliminary check accepts only secp256k1 keys
`TMProposeSet` handling (`src/xrpld/overlay/detail/PeerImp.cpp:1785`)
rejects any node key whose type is not secp256k1 and any signature
outside 64..72 bytes, before trust or signature checks. That is correct
for the current validator key types, but it hard-codes the algorithm
assumption at the framing layer: introducing a new validator signature
scheme (e.g. a post-quantum scheme with kilobyte-scale signatures)
would be silently dropped as "malformed" here rather than negotiated.
Harness: CS-03..CS-05.
Remediation: gate the length/key-type pre-check on the negotiated
protocol/feature set, and add a test that a future key type is rejected
for an explicit, logged reason rather than the generic malformed path.

## F-04 (Informational) Validation signature check is deferred
`TMValidation` is parsed with `checkSignature = false` and verified in
the enqueued job. Canonical-order enforcement plus suppression by raw
hash happen first, and untrusted validations can be dropped before
verification by configuration, so the deferral does not create an
amplification path beyond one bounded parse per unique message.
Harness: CS-08..CS-11.
Remediation: none required; keep the ordering (size, canonical parse,
staleness, trust, suppression, then verify) as an invariant in tests.

## F-05 (Informational) Frame-size defence is complete but split
The 64 MiB limit is enforced outbound in `Message`
(`src/xrpld/overlay/detail/Message.cpp:45`, drop-not-throw) and inbound
in `invokeProtocolMessage`
(`src/xrpld/overlay/detail/ProtocolMessage.h:372`, before allocation),
with a separate 1 KiB ping cap at line 389 and unknown-field discarding
at line 299. The uncompressed 26-bit field cannot encode 64 MiB, so the
inbound payload check is only reachable via the compressed 28-bit
field; both branches are nevertheless checked. Harness: FR-01..FR-10.
Remediation: none required; a single named constant already backs both
sides (`maximiumMessageSize`, note the spelling) — renaming it is a
cosmetic, wide-diff change and is not recommended on its own.

## F-06 (Informational) VL decoder rejects non-encodable lengths
The 3-byte VL decoder rejects lengths above `maxVLLength = 918744`
(`include/xrpl/protocol/Serializer.h:316`), closing the gap where a
decoder would accept lengths the encoder cannot reproduce — a classic
canonicalization mismatch. Boundary behaviour is pinned by harness
cases VL-01..VL-10.
Remediation: none; keep the boundary tests when touching Serializer.
