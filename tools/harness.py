#!/usr/bin/env python3
"""Deterministic negative-test harness (stdlib only).

Models, from source constants at the pinned commit, the reject/accept
behaviour of: variable-length (VL) length decoding, SerialIter bounds,
STObject nesting/duplicate/canonical-order/unknown-field rules, STTx size
bounds, overlay frame-header parsing and size limits, and the preliminary
TMProposeSet / TMValidation checks. This is a model derived from the
source, not the compiled node; see docs/assessment.md for scope.
Every case prints the full SHA-256 of its input bytes."""
import hashlib, json, sys
MAX_VL=918744            # Serializer.h:316 maxVLLength
TX_MIN, TX_MAX = 32, 1024*1024   # Protocol.h:42,45 (megabytes(1))
MAX_MSG = 64*1024*1024   # Message.h:34 maximiumMessageSize
MAX_PING = 1024          # Message.h:37 maximumPingMessageSize
MAX_DEPTH = 10           # STObject.cpp:93 / STVar.cpp:122 (depth > 10 throws)

class Reject(Exception): pass

def decode_vl(b):
    """Serializer.cpp decodeLengthLength/decodeVLLength + getVLDataLength."""
    if not b: raise Reject("truncated VL length")
    b1=b[0]
    if b1<=192: return b1,1
    if b1<=240:
        if len(b)<2: raise Reject("truncated 2-byte VL length")
        return 193+(b1-193)*256+b[1],2
    if b1<=254:
        if len(b)<3: raise Reject("truncated 3-byte VL length")
        n=12481+(b1-241)*65536+b[1]*256+b[2]
        if n>MAX_VL: raise Reject("len>918744")
        return n,3
    raise Reject("b1>254")

def serial_get(data, n):
    """SerialIter::getRaw/getSlice bounds (Serializer.cpp)."""
    if n>len(data): raise Reject("invalid SerialIter getRaw")
    return data[:n]

def parse_object(fields, require_canonical=False, depth=0):
    """STObject::set model: fields = list of (field_code, known, end_marker)."""
    if depth>MAX_DEPTH: raise Reject("Maximum nesting depth of STObject exceeded")
    seen=[]; prev=None
    for code,known,marker in fields:
        if marker=="end_object": break
        if marker=="end_array": raise Reject("Illegal end-of-array marker in object")
        if not known: raise Reject("Unknown field")
        if require_canonical and prev is not None and code<=prev:
            raise Reject("Fields in object are not in canonical order")
        prev=code; seen.append(code)
    if len(seen)!=len(set(seen)): raise Reject("Duplicate field detected")
    return seen

def tx_size(n):
    if n<TX_MIN or n>TX_MAX: raise Reject("Transaction length invalid")
    return n

def frame_header(h):
    """ProtocolMessage.h parseMessageHeader + invokeProtocolMessage limits.
    Returns (payload_wire, uncompressed, msg_type)."""
    if not h: raise Reject("empty header")
    if h[0]&0x80:  # compressed
        if len(h)<10: raise Reject("incomplete compressed header (need more bytes)")
        if h[0]&0x0C: raise Reject("reserved bits set: protocol_error")
        if (h[0]&0xF0)!=0x90: raise Reject("unknown compression algorithm: protocol_error")  # Compression.h:35 LZ4=0x90
        payload=int.from_bytes(h[0:4],"big")&0x0FFFFFFF
        mtype=int.from_bytes(h[4:6],"big"); unc=int.from_bytes(h[6:10],"big")
    elif (h[0]&0xFC)==0:  # uncompressed
        if len(h)<6: raise Reject("incomplete header (need more bytes)")
        payload=int.from_bytes(h[0:4],"big"); mtype=int.from_bytes(h[4:6],"big"); unc=payload
    else:
        raise Reject("no_message: invalid header marker")
    if payload>=MAX_MSG or unc>=MAX_MSG: raise Reject("message_size: >=64MiB")
    return payload,unc,mtype

def ping_frame(payload,unc):
    if unc+6>MAX_PING: raise Reject("message_size: ping over 1KiB")
    return True

def proposal(sig_len, key_type, cur_hash_len, prev_hash_len):
    """PeerImp TMProposeSet preliminary checks."""
    if not (64<=sig_len<=72) or key_type!="secp256k1": raise Reject("Proposal: malformed (signature/key)")
    if cur_hash_len!=32 or prev_hash_len!=32: raise Reject("Proposal: malformed (bad hashes)")
    return True

def validation(nbytes, fields):
    """PeerImp TMValidation: minimum size + canonical order required."""
    if nbytes<50: raise Reject("Validation: Too small")
    return parse_object(fields, require_canonical=True)

CASES=[]
def case(cid, desc, inp, fn, expect):
    CASES.append((cid,desc,inp,fn,expect))

# VL decoding: boundaries 192/193, 12480/12481, 918744/918745, 255
case("VL-01","VL 1-byte max 192",bytes([192]),lambda:decode_vl(bytes([192])),"accept")
case("VL-02","VL 2-byte min 193",bytes([193,0]),lambda:decode_vl(bytes([193,0])),"accept")
case("VL-03","VL 2-byte max 12480",bytes([240,255]),lambda:decode_vl(bytes([240,255])),"accept")
case("VL-04","VL 3-byte min 12481",bytes([241,0,0]),lambda:decode_vl(bytes([241,0,0])),"accept")
case("VL-05","VL max 918744",bytes([254,0x1F,0xFF]) if False else bytes([241+(918744-12481)//65536,((918744-12481)%65536)//256,(918744-12481)%256]),lambda:decode_vl(bytes([241+(918744-12481)//65536,((918744-12481)%65536)//256,(918744-12481)%256])),"accept")
n=918745; vl_over=bytes([241+(n-12481)//65536,((n-12481)%65536)//256,(n-12481)%256])
case("VL-06","VL 918745 over maxVLLength",vl_over,lambda:decode_vl(vl_over),"reject")
case("VL-07","VL first byte 255",bytes([255]),lambda:decode_vl(bytes([255])),"reject")
case("VL-08","VL truncated 2-byte",bytes([200]),lambda:decode_vl(bytes([200])),"reject")
case("VL-09","VL truncated 3-byte",bytes([250,1]),lambda:decode_vl(bytes([250,1])),"reject")
case("VL-10","VL empty",b"",lambda:decode_vl(b""),"reject")
# SerialIter bounds
case("SI-01","getRaw within bounds",b"\x01\x02\x03",lambda:serial_get(b"\x01\x02\x03",3),"accept")
case("SI-02","getRaw past end",b"\x01",lambda:serial_get(b"\x01",2),"reject")
case("SI-03","VL length exceeds remaining bytes",bytes([10])+b"ab",lambda:serial_get(b"ab",decode_vl(bytes([10]))[0]),"reject")
# STObject rules
F=lambda c,k=True,m=None:(c,k,m)
case("OB-01","object canonical order ok",b"1,2,3",lambda:parse_object([F(1),F(2),F(3)],True),"accept")
case("OB-02","object out of canonical order (required)",b"2,1",lambda:parse_object([F(2),F(1)],True),"reject")
case("OB-03","object out of order, canonical not required (tx path)",b"2,1",lambda:parse_object([F(2),F(1)],False),"accept")
case("OB-04","duplicate field",b"1,1",lambda:parse_object([F(1),F(1)]),"reject")
case("OB-05","unknown field",b"99?",lambda:parse_object([F(99,False)]),"reject")
case("OB-06","end-of-array marker in object",b"end_array",lambda:parse_object([F(1,True,"end_array")]),"reject")
case("OB-07","depth 10 ok",b"depth=10",lambda:parse_object([F(1)],depth=10),"accept")
case("OB-08","depth 11 exceeds",b"depth=11",lambda:parse_object([F(1)],depth=11),"reject")
# STTx size
for cid,n,exp in [("TX-01",31,"reject"),("TX-02",32,"accept"),("TX-03",TX_MAX,"accept"),("TX-04",TX_MAX+1,"reject"),("TX-05",0,"reject")]:
    case(cid,f"tx size {n}",str(n).encode(),(lambda n=n:tx_size(n)),exp)
# Overlay framing
def hdr(payload,mtype=30,unc=None,compressed=False,reserved=0,alg=0x90):
    if compressed:
        return bytes([alg|reserved|((payload>>24)&0x0F),(payload>>16)&255,(payload>>8)&255,payload&255,(mtype>>8)&255,mtype&255])+ (unc or 0).to_bytes(4,"big")
    return payload.to_bytes(4,"big")+mtype.to_bytes(2,"big")
case("FR-01","uncompressed frame ok",hdr(100),lambda:frame_header(hdr(100)),"accept")
case("FR-02","uncompressed payload 64MiB-1",hdr(MAX_MSG-1),lambda:frame_header(hdr(MAX_MSG-1)),"accept")
case("FR-03","uncompressed payload 64MiB (exceeds 26-bit field, invalid marker)",hdr(MAX_MSG),lambda:frame_header(hdr(MAX_MSG)),"reject")
case("FR-04","compressed uncompressed_size 64MiB (pre-allocation reject)",hdr(1024,unc=MAX_MSG,compressed=True),lambda:frame_header(hdr(1024,unc=MAX_MSG,compressed=True)),"reject")
case("FR-05","compressed reserved bits set",hdr(100,unc=100,compressed=True,reserved=0x04),lambda:frame_header(hdr(100,unc=100,compressed=True,reserved=0x04)),"reject")
case("FR-06","compressed unknown algorithm",hdr(100,unc=100,compressed=True,alg=0xA0),lambda:frame_header(hdr(100,unc=100,compressed=True,alg=0xA0)),"reject")
case("FR-07","invalid header marker (0x40)",bytes([0x40,0,0,1,0,30]),lambda:frame_header(bytes([0x40,0,0,1,0,30])),"reject")
case("FR-08","truncated uncompressed header",b"\x00\x00\x01",lambda:frame_header(b"\x00\x00\x01"),"reject")
case("FR-09","ping at 1KiB limit",b"ping1018",lambda:ping_frame(1018,1018),"accept")
case("FR-10","ping over 1KiB limit",b"ping1019",lambda:ping_frame(1019,1019),"reject")
# Consensus messages: proposal / validation preliminary checks
case("CS-01","proposal sig 64B secp256k1 hashes 32B",b"prop-ok",lambda:proposal(64,"secp256k1",32,32),"accept")
case("CS-02","proposal sig 72B ok",b"prop72",lambda:proposal(72,"secp256k1",32,32),"accept")
case("CS-03","proposal sig 63B",b"prop63",lambda:proposal(63,"secp256k1",32,32),"reject")
case("CS-04","proposal sig 73B",b"prop73",lambda:proposal(73,"secp256k1",32,32),"reject")
case("CS-05","proposal non-secp256k1 key type",b"prop-ed",lambda:proposal(64,"ed25519",32,32),"reject")
case("CS-06","proposal currenttxhash 31B",b"prop-h31",lambda:proposal(64,"secp256k1",31,32),"reject")
case("CS-07","proposal previousledger 33B",b"prop-h33",lambda:proposal(64,"secp256k1",32,33),"reject")
case("CS-08","validation 49B too small",b"v"*49,lambda:validation(49,[F(1)]),"reject")
case("CS-09","validation 50B canonical ok",b"v"*50,lambda:validation(50,[F(1),F(2)]),"accept")
case("CS-10","validation non-canonical field order",b"v-noncanon",lambda:validation(64,[F(2),F(1)]),"reject")
case("CS-11","validation duplicate field",b"v-dup",lambda:validation(64,[F(1),F(1)]),"reject")

def main():
    rows=[]; fails=0
    for cid,desc,inp,fn,expect in CASES:
        try:
            fn(); observed="accept"; detail="ok"
        except Reject as e:
            observed="reject"; detail=str(e)
        ok = observed==expect
        if not ok: fails+=1
        rows.append({"id":cid,"description":desc,"input_sha256":hashlib.sha256(inp).hexdigest(),
                     "expected":expect,"observed":observed,"detail":detail,"pass":ok})
        print(f"{cid} {'PASS' if ok else 'FAIL'} expected={expect} observed={observed} "
              f"input_sha256={rows[-1]['input_sha256']} detail={detail} :: {desc}")
    print(f"SUMMARY cases={len(rows)} pass={len(rows)-fails} fail={fails}")
    if "--json" in sys.argv:
        print(json.dumps(rows,indent=2,sort_keys=True))
    return 1 if fails else 0
if __name__=="__main__": sys.exit(main())
