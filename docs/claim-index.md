# Claim index

Status: SUPPORTED = backed by pinned source and/or harness output in
this pack. UNSUPPORTED = not established by this pack's evidence and
not asserted anywhere in it.

| # | Claim | Status | Evidence |
|---|-------|--------|----------|
| C-01 | Tx deserialization rejects sizes outside 32 B..1 MiB | SUPPORTED | Protocol.h:42,45; STTx.cpp:97; harness TX-01..TX-05 |
| C-02 | VL lengths >918744, first byte 255, and truncated VL prefixes are rejected | SUPPORTED | Serializer.h:316; Serializer.cpp decode*; harness VL-01..VL-10 |
| C-03 | SerialIter getters bounds-check instead of over-reading | SUPPORTED | Serializer.cpp SerialIter::*; harness SI-01..SI-03 |
| C-04 | Unknown fields, duplicate fields, end-of-array in object, and depth >10 are rejected | SUPPORTED | STObject.cpp set/ctor:93; STVar.cpp:122; harness OB-04..OB-08 |
| C-05 | Canonical field order is required for validations but not for transactions | SUPPORTED | PeerImp.cpp:2437 region; STTx.cpp:97; harness OB-02/OB-03, CS-10 |
| C-06 | Overlay frames >=64 MiB (payload or uncompressed) and pings >1 KiB are rejected before content parsing | SUPPORTED | Message.h:34,37; ProtocolMessage.h:372,389; harness FR-01..FR-10 |
| C-07 | Unknown protobuf fields are discarded so peer padding is not relayed | SUPPORTED | ProtocolMessage.h:299 |
| C-08 | Proposal pre-checks reject sig outside 64..72 B, non-secp256k1 keys, non-32 B hashes | SUPPORTED | PeerImp.cpp:1785; harness CS-01..CS-07 |
| C-09 | Validations <50 B are rejected; signature verification is deferred to the job | SUPPORTED | PeerImp.cpp:2437; harness CS-08..CS-11 |
| C-10 | Malformed peer input is charged to the sending peer | SUPPORTED | PeerImp.cpp handleTransaction/onMessage fee updates; inventory consensus_messages |
| C-11 | The compiled node rejects these inputs identically at runtime | UNSUPPORTED | Harness models source rules; node was not built or run |
| C-12 | No memory-safety bug exists in the parsers | UNSUPPORTED | No fuzzing or sanitizer run in this pack |
| C-13 | Consensus safety/liveness holds under Byzantine validators | UNSUPPORTED | Out of scope; no consensus simulation performed |
| C-14 | Performance/DoS cost bounds under sustained peer flooding | UNSUPPORTED | No load measurement; only static limits and fee charging reviewed |
| C-15 | Other message types (ledger data, manifests, endpoints) are equally hardened | UNSUPPORTED | Inventory lists surfaces; deep review covered tx/proposal/validation/framing only |
