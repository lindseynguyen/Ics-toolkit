#!/usr/bin/env python3
"""Check that a command is only called accepted when the device said so.

    python3 tests/test_outcomes.py
"""
from __future__ import annotations

import os
import struct
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import make_fixtures as mk                                    # noqa: E402
from icsctf import bacnet, dnp3, iec104, modbus, pcapio, s7comm, timeline  # noqa: E402

A, D = "10.0.0.1", "10.0.0.2"
failures = []


def check(name, got, want):
    ok = got == want
    print(("  ok  " if ok else " FAIL ") + name + ("" if ok else f": got {got!r}, want {want!r}"))
    if not ok:
        failures.append(name)


def capture(steps, port, udp=False):
    """steps: (from_client, client_port, payload) -> (path, packets)"""
    path = os.path.join(tempfile.mkdtemp(prefix="outcome-"), "t.pcap")
    w = mk.PcapWriter(path)
    send = w.udp if udp else w.tcp
    for up, cport, data in steps:
        if up:
            send(A, D, cport, port, data)
        else:
            send(D, A, port, cport, data)
    w.close()
    return path, pcapio.read_many([path])


def test_modbus():
    wr = lambda reg, val: struct.pack(">BHH", 6, reg, val)          # noqa: E731
    path, pk = capture([
        (True, 4001, mk.mbap(1, 1, wr(10, 5))), (False, 4001, mk.mbap(1, 1, wr(10, 5))),
        (True, 4001, mk.mbap(2, 1, wr(11, 5))), (False, 4001, mk.mbap(2, 1, b"\x86\x02")),
        (True, 4001, mk.mbap(3, 1, wr(12, 5))),
        # same transaction id on two connections: the replies must not be swapped
        (True, 4002, mk.mbap(9, 1, wr(13, 5))), (True, 4003, mk.mbap(9, 1, wr(14, 5))),
        (False, 4003, mk.mbap(9, 1, b"\x86\x03")), (False, 4002, mk.mbap(9, 1, wr(13, 5))),
        # a client that never changes its transaction id
        (True, 4004, mk.mbap(0, 1, wr(15, 5))), (True, 4004, mk.mbap(0, 1, wr(16, 5))),
        (False, 4004, mk.mbap(0, 1, wr(16, 5))),
        (True, 4005, mk.mbap(1, 1, wr(17, 5))), (False, 4005, mk.mbap(1, 1, b"\x86\x05")),
    ], 502)
    got = {m.addr: modbus.outcome(r).status for m, r in modbus.pair(modbus.extract(pk))}
    check("modbus", got, {10: "accepted", 11: "refused", 12: "no reply", 13: "accepted",
                          14: "refused", 15: "no reply", 16: "accepted", 17: "no reply"})
    sev = {e.summary.split("hreg ")[1][:2]: e.severity for e in timeline.from_capture(path)
           if e.kind == "modbus-write"}
    check("modbus severity", (sev["10"], sev["11"], sev["12"]), (3, 2, 2))


def test_s7():
    item = b"\x12\x0a\x10\x08\x00\x01\x00\x01\x84\x00\x00\x10"
    data = b"\x00\x07\x00\x04" + struct.pack(">f", 4.25)
    one, two = b"\x05\x01" + item, b"\x05\x02" + item * 2
    stop = b"\x29\x00\x00\x00\x00\x09P_PROGRAM"
    _, pk = capture([
        (True, 5001, mk.s7_job(1, one, data)), (False, 5001, mk.s7_ack(1, b"\x05\x01", b"\xff")),
        # clean header, failed item
        (True, 5001, mk.s7_job(2, one, data)), (False, 5001, mk.s7_ack(2, b"\x05\x01", b"\x05")),
        (True, 5001, mk.s7_job(3, two, data * 2)),
        (False, 5001, mk.s7_ack(3, b"\x05\x02", b"\xff\x03")),
        (True, 5001, mk.s7_job(4, stop)), (False, 5001, mk.s7_ack(4, b"\x29", err=0x8104)),
        (True, 5001, mk.s7_job(5, stop)), (False, 5001, mk.s7_ack(5, b"\x29")),
        (True, 5001, mk.s7_job(6, stop)),
        (True, 5001, mk.s7_job(7, b"\x04\x01" + item)),
        (False, 5001, mk.s7_ack(7, b"\x04\x01", b"\xff\x07\x00\x04" + struct.pack(">f", 1.5))),
    ], 102)
    msgs = s7comm.extract(pk)
    res = s7comm.outcomes(msgs)
    jobs = {m.pduref: m for m in msgs if m.rosctr == "job"}
    got = {n: res[id(m)].status for n, m in jobs.items()}
    check("s7", got, {1: "accepted", 2: "refused", 3: "accepted", 4: "refused",
                      5: "accepted", 6: "no reply", 7: "accepted"})
    check("s7 failed item", res[id(jobs[2])].detail, "item 1: invalid-address")
    check("s7 partial write", res[id(jobs[3])].detail, "partly, item 2: access-denied")
    check("s7 read value", jobs[7].items[0].value, 1.5)
    check("s7 written value", jobs[1].items[0].value, 4.25)

    def write(kind, body):                      # (item type, data section)
        it = b"\x12\x0a\x10" + bytes([kind]) + item[4:]
        pk = capture([(True, 5001, mk.s7_job(1, b"\x05\x01" + it, body))], 102)[1]
        return s7comm.extract(pk)[0].items[0].value
    check("s7 value types", [
        write(0x01, b"\x00\x03\x00\x01\x01"),            # BIT, length 1 bit
        write(0x05, b"\x00\x05\x00\x10\xff\xfe"),        # INT, length 16 bits
        write(0x07, b"\x00\x06\x00\x04\x00\x00\x01\x00"),  # DINT, length 4 bytes
        write(0x02, b"\x00\x04\x00\x20\x41\x20\x00\x00"),  # 4 BYTE, 32 bits
    ], [1, -2, 256, "0x41200000 (as real: 10.0)"])


def crob(status):
    return b"\x0c\x01\x17\x01\x05\x03\x01" + struct.pack("<II", 100, 0) + bytes([status])


def rsp(seq, objects=b"", iin=b"\x00\x00"):
    return mk.dnp3_frame(10, 1, bytes([0xC0 | seq, 0x81]) + iin + objects)


def req(seq, func, objects=b""):
    return mk.dnp3_frame(1, 10, bytes([0xC0 | seq, func]) + objects)


def test_dnp3():
    _, pk = capture([
        (True, 6001, req(1, 5, crob(0))), (False, 6001, rsp(1, crob(0))),
        (True, 6001, req(2, 5, crob(0))), (False, 6001, rsp(2, crob(7))),
        (True, 6001, req(3, 5, crob(0))),
        (True, 6001, req(4, 6, crob(0))),
        (True, 6001, req(5, 21)), (False, 6001, rsp(5, iin=b"\x00\x01")),
        (True, 6001, req(6, 5, crob(0))), (False, 6001, rsp(6)),
        # an answer to another request is not an answer to this one
        (True, 6001, req(7, 5, crob(0))), (False, 6001, rsp(8, crob(0))),
    ], 20000)
    msgs = dnp3.extract(pk)
    res = dnp3.outcomes(msgs)
    got = {m.seq: res[id(m)].status for m in msgs if m.app_func != "response"}
    check("dnp3", got, {1: "accepted", 2: "refused", 3: "no reply", 4: "no reply",
                        5: "refused", 6: "no reply", 7: "no reply"})

    def restart(before, after):
        steps = [(True, 6001, req(0, 1)), (False, 6001, rsp(0, iin=before)),
                 (True, 6001, req(1, 13))]
        if after is not None:
            steps += [(True, 6001, req(2, 1)), (False, 6001, rsp(2, iin=after))]
        note = dnp3.restart_evidence(dnp3.extract(capture(steps, 20000)[1]))[0]
        return "supports" if "supports a real" in note else "not proven" \
            if "not proven" in note else "may be older"
    on, off = b"\x80\x00", b"\x00\x00"
    check("dnp3 restart evidence",
          [restart(off, on), restart(on, None), restart(on, on), restart(off, off)],
          ["supports", "not proven", "may be older", "not proven"])


def test_iec104():
    cmd = lambda ioa, sel: mk.io(ioa, bytes([0x01 | (0x80 if sel else 0)]))  # noqa: E731
    act, con = 6, 7

    def fr(cot, ioa, sel, neg=False):
        return mk.i_frame(0, 0, mk.asdu(45, cot, 1, cmd(ioa, sel), negative=neg))
    _, pk = capture([
        (True, 7001, fr(act, 1, False)), (False, 7001, fr(con, 1, False)),
        (True, 7001, fr(act, 2, False)), (False, 7001, fr(con, 2, False, True)),
        # the select is confirmed, the execute is not
        (True, 7001, fr(act, 3, True)), (False, 7001, fr(con, 3, True)),
        (True, 7001, fr(act, 3, False)),
        # unknown object address, mirrored back with the negative bit
        (True, 7001, fr(act, 4, False)), (False, 7001, fr(47, 4, False, True)),
    ], 2404)
    msgs = iec104.extract(pk)
    res = iec104.outcomes(msgs)
    got = {(m.objects[0].ioa, bool(m.objects[0].select)): res[id(m)].status
           for m in msgs if id(m) in res}
    check("iec104", got, {(1, False): "accepted", (2, False): "refused", (3, True): "accepted",
                          (3, False): "no reply", (4, False): "refused"})


def test_bacnet():
    def dcc(iid, pw):
        return mk.bvlc(bytes([0x00, 0x05, iid, 0x11]) + mk.ctx(1, b"\x01")
                       + bytes([0x2D, len(pw) + 1, 0x00]) + pw.encode())

    def wp(iid):
        return mk.bvlc(bytes([0x00, 0x05, iid, 0x0F]) + mk.ctx(0, mk.objid(4, 1))
                       + mk.ctx(1, b"\x55") + b"\x3e\x91\x01\x3f" + mk.ctx(4, b"\x08"))
    err = lambda iid, svc: mk.bvlc(bytes([0x50, iid, svc, 0x91, 4, 0x91, 26]))   # noqa: E731
    ack = lambda iid, svc: mk.bvlc(bytes([0x20, iid, svc]))                      # noqa: E731
    path, pk = capture([
        # the invoke id is reused: both attempts must survive
        (True, 47808, dcc(1, "aaaa")), (False, 47808, err(1, 0x11)),
        (True, 47808, dcc(1, "bbbb")), (False, 47808, ack(1, 0x11)),
        # one request sent twice before the answer is one attempt
        (True, 47808, dcc(2, "cccc")), (True, 47808, dcc(2, "cccc")),
        (False, 47808, err(2, 0x11)),
        (True, 47808, dcc(3, "dddd")),
        (True, 47808, wp(4)), (False, 47808, err(4, 0x0F)),
        (True, 47808, wp(5)),
    ], 47808, udp=True)
    res = bacnet.correlate(bacnet.extract(pk))
    check("bacnet", [(r["request"].password, r["outcome"]) for r in res.values()][:4],
          [("aaaa", "error"), ("bbbb", "ok"), ("cccc", "error"), ("dddd", "no-response")])
    text = [e.summary for e in timeline.from_capture(path) if e.kind.startswith("bacnet")]
    check("bacnet silent attempt is not called refused",
          "not answered in the capture" in text[3], True)
    check("bacnet failed write is not called written",
          [t.startswith("tried to write") for t in text[4:]], [True, True])


if __name__ == "__main__":
    for t in (test_modbus, test_s7, test_dnp3, test_iec104, test_bacnet):
        t()
    print("\n" + ("all outcome checks passed" if not failures else f"{len(failures)} failed"))
    sys.exit(1 if failures else 0)
