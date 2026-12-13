# Assessment: input validation, transaction parsing, consensus messages

Pinned source: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
All file:line citations were taken from a local checkout of that commit
and are reproduced mechanically in `evidence/inventory.json`
(147 files scanned, 204 surface entries, 6 categories).

## Method and scope
1. Inventory: `tools/inventory.py` scans the pinned tree for the
   deserialization, bounds-checking, validity, overlay-framing, and
   consensus-message surfaces and records file:line for each hit.
2. Negative tests: `tools/harness.py` is a deterministic, stdlib-only
   model whose constants and reject rules are transcribed from the
   pinned source (each constant cites its source line). It feeds
   malformed transaction/message inputs at and beyond every boundary
   and checks accept/reject against the source rule. 47 cases, all pass
   (`evidence/harness-output.txt`, unedited, full input SHA-256 each).
3. Limitation: the harness models the source rules; it does not execute
   the compiled node. Claims that would require running the node, a
   live network, or a fuzzer are marked UNSUPPORTED in
   `docs/claim-index.md` and are not asserted.

## Transaction parsing
- `STTx::STTx(SerialIter&)` (`src/libxrpl/protocol/STTx.cpp:97`) rejects
  lengths outside 32 B..1 MiB (`txMinSizeBytes`/`txMaxSizeBytes`,
  `include/xrpl/protocol/Protocol.h:42,45`), rejects an embedded object
  terminator, then applies the transaction-type template
  (`applyTemplate`), which throws on missing required fields, explicit
  defaults, and non-discardable fields in disallowed locations
  (`src/libxrpl/protocol/STObject.cpp`, applyTemplate).
- `STObject::set` rejects unknown fields, an end-of-array marker inside
  an object, and duplicate fields (checked over sorted fields after
  parsing). Nesting depth > 10 throws in both `STObject`
  (`STObject.cpp:93`) and `STVar` (`STVar.cpp:122`), bounding recursion
  from nested objects/arrays.
- Canonical field order is enforced only when the caller passes
  `requireCanonicalOrder`. The transaction path does not; the validation
  path does (see Consensus messages). Harness cases OB-02/OB-03 pin this
  asymmetry down explicitly.
- Variable-length fields: VL length decoding
  (`src/libxrpl/protocol/Serializer.cpp`, decodeLengthLength /
  decodeVLLength) accepts 1-byte (<=192), 2-byte (193..12480) and
  3-byte (12481..918744) forms; `maxVLLength = 918744`
  (`include/xrpl/protocol/Serializer.h:316`) and the 3-byte decoder
  rejects lengths the encoder cannot write back (918745+), first byte
  255, and truncated length prefixes. `SerialIter` getters
  (get8/16/32/64, getRaw, getSlice, getVL) bounds-check against the
  remaining bytes and throw instead of over-reading.
- Validity after parsing: `checkValidity`
  (`src/xrpld/app/tx/detail/apply.cpp:44`) verifies the signature
  (fully-canonical form when the amendment is enabled), caches
  sig-good/sig-bad and local-good/local-bad in the HashRouter, and
  rejects inner-batch transactions carrying signature material.
  Per-type `preflight`/`preclaim` checks run in the apply steps.

## Overlay framing (all peer messages)
- Frame header parsing (`src/xrpld/overlay/detail/ProtocolMessage.h`):
  uncompressed frames carry a 26-bit payload size; compressed frames
  carry algorithm bits, a 28-bit masked payload size, and a 32-bit
  uncompressed size. Reserved bits set, or an algorithm other than LZ4
  (`0x90`, `src/xrpld/overlay/Compression.h:35`), is a protocol error;
  an unrecognized marker is `no_message`.
- Size limits are checked in `invokeProtocolMessage` before content
  parsing/allocation: payload or uncompressed size >= 64 MiB
  (`maximiumMessageSize`, `src/xrpld/overlay/Message.h:34`) is rejected
  with `message_size`, and ping frames over 1 KiB total
  (`maximumPingMessageSize`, `Message.h:37`) are rejected at the header.
  Because the uncompressed size field is 26 bits, an uncompressed frame
  cannot even encode 64 MiB; the compressed path is where the
  pre-allocation check matters, and it is present.
- Protobuf content is parsed from exactly one frame
  (`buffers_prefix(total_wire_size)`), and unknown fields are discarded
  (`DiscardUnknownFields`, `ProtocolMessage.h:299`) so peer-added
  padding is not relayed onward at no cost to the sender.
- Outbound construction mirrors the limit: `Message` drops (does not
  throw on) a serialized message >= 64 MiB
  (`src/xrpld/overlay/detail/Message.cpp:45`), so a builder bug cannot
  terminate an I/O thread via the 26-bit length field.

## Consensus messages
- `TMTransaction`: `PeerImp::handleTransaction`
  (`src/xrpld/overlay/detail/PeerImp.cpp:1331`) deserializes via
  `STTx` inside a try/catch; junk is charged `feeInvalidData`.
  Inner-batch-flagged transactions are dropped with a moderate-burden
  fee before relay; duplicates are suppressed via the HashRouter
  (known-bad charged `feeUselessData`); queue depth is capped by
  `MAX_TRANSACTIONS` before a job is enqueued.
- `TMProposeSet` (`PeerImp.cpp:1785`): preliminary checks reject a
  signature outside 64..72 bytes, a non-secp256k1 node key, and
  current-tx-hash / previous-ledger fields that are not 32 bytes,
  before any signature verification; untrusted proposals can be dropped
  pre-verification by configuration; duplicates are suppressed by a
  proposal unique-id before the check job is enqueued.
- `TMValidation` (`PeerImp.cpp:2437`): validations under 50 bytes are
  rejected as malformed; deserialization requires canonical field order
  (`requireCanonicalOrder = true`) because the relay suppression key is
  the hash of the raw bytes, so a re-encoded copy cannot pass as a new
  message; signature checking is deferred to the validation job
  (`checkSignature = false` at parse), staleness is checked against
  sign/seen time, and untrusted validations can be dropped before
  verification by configuration.
- Resource charging is consistent: malformed/invalid peer input is
  charged to the peer (`feeInvalidData`, `feeInvalidSignature`,
  `feeMalformedRequest`, `feeUselessData`) rather than silently dropped,
  which prices deserialization work back to the sender.

## Residual observations
See `docs/findings.md`. No critical or high severity issue was
established from the pinned source; the findings are hardening and
consistency items, each with the exact source location.
