# SPDX-License-Identifier: GPL-2.0
"""List the frames of one BSS in a sniffer capture, with what each beacon's TIM tells a station.

    b43trace air-frames capture.pcap BSSID [--sta MAC --aid N] [--from S] [--to S]

The capture is a pcap file with radiotap headers. For power save problems the
question is which beacon announced a frame and when the station fetched it;
tcpdump prints beacons without their TIM. A beacon here is

    12.102400 Beacon             AP > all    214 DTIM 0/2 group 0 aid1 1

DTIM count and period, whether group frames wait, and whether the station with
that AID has frames waiting. Any other frame has its flags (P power save, M more
data, R retry, E protected), the ends, the length and the sequence number.
Times are the capture's own.
"""
import argparse
import struct
import sys

SUBTYPES = {
    0: {0: "AssocReq", 1: "AssocResp", 2: "ReassocReq", 3: "ReassocResp", 4: "ProbeReq",
        5: "ProbeResp", 8: "Beacon", 9: "ATIM", 10: "Disassoc", 11: "Auth", 12: "Deauth",
        13: "Action", 14: "ActionNoAck"},
    1: {2: "Trigger", 4: "BfPoll", 5: "NDPA", 7: "CtlWrap", 8: "BAR", 9: "BA", 10: "PS-Poll",
        11: "RTS", 12: "CTS", 13: "ACK", 14: "CF-End"},
    2: {0: "Data", 4: "Null", 8: "QoS", 12: "QoSNull"},
}
FLAGS = (("P", 0x1000), ("M", 0x2000), ("R", 0x0800), ("E", 0x4000))
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
RADIOTAP = 127
BROADCAST = "ff:ff:ff:ff:ff:ff"


def packets(path):
    """(seconds, frame) of a pcap file, without the radiotap header."""
    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] not in MAGIC:
            sys.exit(f"{path}: not a pcap file (convert pcapng with editcap -F pcap)")
        order, unit = MAGIC[head[:4]]
        link = struct.unpack(order + "I", head[20:24])[0] & 0xffff
        if link != RADIOTAP:
            sys.exit(f"{path}: link type {link}, not radiotap")
        rec = struct.Struct(order + "4I")
        while True:
            head = f.read(rec.size)
            if len(head) < rec.size:
                return
            sec, frac, size, _ = rec.unpack(head)
            data = f.read(size)
            if len(data) >= 4:
                yield sec + frac / unit, data[struct.unpack_from("<H", data, 2)[0]:]


def tim(beacon, aid):
    """(count, period, group frames, frames for aid), None without a TIM."""
    o = 24 + 12
    while o + 2 <= len(beacon):
        eid, n = beacon[o], beacon[o + 1]
        body = beacon[o + 2:o + 2 + n]
        if eid == 5 and len(body) >= 4:
            at = aid // 8 - (body[2] & 0xfe)
            bitmap = body[3:]
            waiting = 0 <= at < len(bitmap) and bitmap[at] >> aid % 8 & 1
            return body[0], body[1], body[2] & 1, int(waiting)
        o += 2 + n
    return None


def frames(path, bssid, sta=None, aid=1):
    """(seconds, name, flags, [addr1, addr2, addr3], note, length)"""
    for ts, b in packets(path):
        if len(b) < 10:
            continue
        fc = struct.unpack_from("<H", b)[0]
        kind, sub = fc >> 2 & 3, fc >> 4 & 15
        addrs = [b[o:o + 6].hex(":") if len(b) >= o + 6 else "" for o in (4, 10, 16)]
        if kind == 1 and sub in (12, 13):       # CTS and ACK end after addr1
            addrs[1:] = "", ""
        if bssid not in addrs and not (sta and sta in addrs):
            continue
        name = SUBTYPES.get(kind, {}).get(sub, f"{kind}/{sub}")
        note = ""
        if name == "Beacon":
            t = tim(b, aid)
            note = f"DTIM {t[0]}/{t[1]} group {t[2]} aid{aid} {t[3]}" if t else "no TIM"
        elif kind != 1 and len(b) >= 24:
            note = f"sn {struct.unpack_from('<H', b, 22)[0] >> 4}"
        yield ts, name, "".join(c for c, bit in FLAGS if fc & bit), addrs, note, len(b)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("bssid", type=str.lower)
    ap.add_argument("--sta", type=str.lower, help="also this station's frames that lack the BSSID, "
                    "and it is called `sta`")
    ap.add_argument("--aid", type=int, default=1, help="the station's AID (default 1)")
    ap.add_argument("--from", dest="lo", type=float, default=0, help="first second")
    ap.add_argument("--to", dest="hi", type=float, default=float("inf"), help="last second")
    args = ap.parse_args()

    names = {args.bssid: "AP", BROADCAST: "all", "": "-"}
    if args.sta:
        names[args.sta] = "sta"
    for ts, name, flags, (dst, src, _), note, size in frames(args.capture, args.bssid, args.sta, args.aid):
        if args.lo <= ts <= args.hi:
            print(f"{ts:.6f} {name:<11} {flags:<3} {names.get(src, src[-5:]):>5} > "
                  f"{names.get(dst, dst[-5:]):<5} {size:4} {note}".rstrip())


if __name__ == "__main__":
    try:
        main()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
