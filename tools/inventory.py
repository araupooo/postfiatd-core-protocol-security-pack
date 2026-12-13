#!/usr/bin/env python3
"""Inventory input-validation / tx-parsing / consensus-message surfaces.
Stdlib only. Usage: inventory.py --root <postfiatd-checkout> [--out FILE]"""
import argparse, json, re, sys
from pathlib import Path
PIN="0085a1ff885d6a446369cf73a4430f75af22be55"
# category -> (path globs, regex)
RULES={
 "tx_deserialization": (["src/libxrpl/protocol/*.cpp","include/xrpl/protocol/*.h"],
   r"STTx::STTx\(SerialIter|txMinSizeBytes|txMaxSizeBytes|Transaction length invalid|object terminator"),
 "serial_iter_bounds": (["src/libxrpl/protocol/Serializer.cpp","include/xrpl/protocol/Serializer.h"],
   r"SerialIter::(get8|get16|get32|get64|getFieldID|getRaw|getSlice|getVL|skip)|maxVLLength|decodeVLLength|decodeLengthLength|encodeLengthLength"),
 "object_validation": (["src/libxrpl/protocol/STObject.cpp","src/libxrpl/protocol/STArray.cpp","src/libxrpl/protocol/STVar.cpp","include/xrpl/protocol/STObject.h","include/xrpl/protocol/STValidation.h"],
   r"depth > 10|Maximum nesting depth|Duplicate field|canonical order|Unknown field|end-of-array|applyTemplate|is required but missing|disallowed location|explicitly set to default|requireCanonicalOrder"),
 "tx_validity_and_apply": (["src/xrpld/app/tx/detail/apply.cpp","src/xrpld/app/tx/apply.h","src/xrpld/app/tx/applySteps.h"],
   r"checkValidity|passesLocalChecks|checkSign|RequireFullyCanonicalSig|preflight\(|preclaim\("),
 "overlay_framing": (["src/xrpld/overlay/detail/ProtocolMessage.h","src/xrpld/overlay/detail/Message.cpp","src/xrpld/overlay/Message.h"],
   r"maximiumMessageSize|maximumPingMessageSize|parseMessageHeader|parseMessageContent|invokeProtocolMessage|DiscardUnknownFields|message_size|protocol_error|uncompressed_size|payload_wire_size"),
 "consensus_messages": (["src/xrpld/overlay/detail/PeerImp.cpp"],
   r"PeerImp::onMessage\(std::shared_ptr<protocol::(TMTransaction|TMProposeSet|TMValidation|TMStatusChange|TMHaveTransactionSet)>|PeerImp::handleTransaction|feeInvalidData|feeInvalidSignature|feeMalformedRequest|stringIsUint256Sized|tfInnerBatchTxn|Too small"),
}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--root",required=True); ap.add_argument("--out")
    a=ap.parse_args(); root=Path(a.root)
    entries=[]; scanned=set()
    for cat,(globs,pat) in sorted(RULES.items()):
        rx=re.compile(pat)
        for g in globs:
            for f in sorted(root.glob(g)):
                if not f.is_file(): continue
                scanned.add(str(f.relative_to(root)))
                for i,line in enumerate(f.read_text(errors="replace").splitlines(),1):
                    if rx.search(line):
                        entries.append({"category":cat,"file":str(f.relative_to(root)),"line":i,"text":line.strip()[:200]})
    entries.sort(key=lambda e:(e["category"],e["file"],e["line"]))
    doc={"pinned_commit":PIN,"files_scanned":len(scanned),"entry_count":len(entries),
         "categories":{c:sum(1 for e in entries if e["category"]==c) for c in sorted(RULES)},
         "entries":entries}
    out=json.dumps(doc,indent=2,sort_keys=True)+"\n"
    if a.out: Path(a.out).write_text(out)
    else: sys.stdout.write(out)
    print(f"inventory: files_scanned={len(scanned)} entries={len(entries)} categories={doc['categories']}",file=sys.stderr)
if __name__=="__main__": main()
