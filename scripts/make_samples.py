"""Generate the sample captures in samples/.

Every capture describes the same small, fictional plant. All names, addresses and values are
invented. The frames are built byte by byte from the protocol specifications (no third-party
libraries), so you can read this file to see exactly what each attack looks like on the wire.

    python3 scripts/make_samples.py        # writes samples/*.pcap

The output is deterministic: running it twice gives identical files.

These captures contain only the traffic a sensor would see. This script cannot send anything on a
network; it only writes files.
"""

from __future__ import annotations

import random
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
BASE_TS = 1768464000  # 2026-01-15 08:00:00 UTC

# ------------------------------------------------------------------------------------- the plant

HOSTS = {
    # Control network (OT_DEVICES)
    "plc-s7": ("192.168.10.10", "02:00:00:0a:00:10"),        # Siemens S7 PLC
    "plc-modbus": ("192.168.10.11", "02:00:00:0a:00:11"),    # Modbus PLC
    "rtu-dnp3": ("192.168.10.30", "02:00:00:0a:00:30"),      # DNP3 outstation (RTU)
    # Supervisory network (ICS_CLIENTS)
    "hmi-01": ("192.168.20.11", "02:00:00:14:00:11"),        # HMI and SCADA master
    "hmi-02": ("192.168.20.12", "02:00:00:14:00:12"),
    "ews-01": ("192.168.20.50", "02:00:00:14:00:50"),        # engineering workstation
    "unknown": ("192.168.20.99", "02:00:00:14:00:99"),       # a laptop nobody registered
    # Office network (outside ICS_CLIENTS)
    "office-laptop": ("10.0.50.23", "02:00:00:32:00:23"),
}
ROUTER_MAC = "02:00:00:00:00:01"


def mac_b(m: str) -> bytes:
    return bytes(int(x, 16) for x in m.split(":"))


def ip_b(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Capture:
    def __init__(self, seed: int, start: int):
        self.frames: list[tuple[float, bytes]] = []
        self.rng = random.Random(seed)
        self.ts = float(start)
        self.ip_id = 0

    def frame(self, src: str, dst: str, l4: bytes, proto: int = 6):
        sip, smac = HOSTS[src]
        dip, dmac = HOSTS[dst]
        # Different subnets: the frame comes through the router.
        if sip.split(".")[:3] != dip.split(".")[:3]:
            smac = ROUTER_MAC
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), self.ip_id, 0x4000, 64, proto, 0,
                         ip_b(sip), ip_b(dip))
        ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
        eth = mac_b(dmac) + mac_b(smac) + struct.pack("!H", 0x0800)
        self.frames.append((self.ts, eth + ip + l4))
        self.ts += 0.002

    def write(self, name: str):
        OUT.mkdir(exist_ok=True)
        with (OUT / name).open("wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, data in self.frames:
                sec = int(ts)
                usec = int(round((ts - sec) * 1e6))
                fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
                fh.write(data)


def tcp_segment(sip, dip, sport, dport, seq, ack, flags, payload=b""):
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = ip_b(sip) + ip_b(dip) + struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    return hdr[:16] + struct.pack("!H", c) + hdr[18:] + payload


class Tcp:
    """One TCP connection: handshake, request/response pairs, then a clean close."""

    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01

    def __init__(self, cap: Capture, client: str, server: str, dport: int):
        self.cap, self.c, self.s, self.dport = cap, client, server, dport
        self.sport = cap.rng.randint(49152, 65000)
        self.cseq = cap.rng.randint(1, 2**31)
        self.sseq = cap.rng.randint(1, 2**31)
        self._send(True, self.SYN)
        self._send(False, self.SYN | self.ACK)
        self._send(True, self.ACK)

    def _send(self, from_client: bool, flags: int, data: bytes = b""):
        c, s = HOSTS[self.c][0], HOSTS[self.s][0]
        if from_client:
            ack = self.sseq if flags != self.SYN else 0
            seg = tcp_segment(c, s, self.sport, self.dport, self.cseq, ack, flags, data)
            self.cap.frame(self.c, self.s, seg)
            self.cseq = (self.cseq + len(data) + (1 if flags & (self.SYN | self.FIN) else 0)) & 0xFFFFFFFF
        else:
            seg = tcp_segment(s, c, self.dport, self.sport, self.sseq, self.cseq, flags, data)
            self.cap.frame(self.s, self.c, seg)
            self.sseq = (self.sseq + len(data) + (1 if flags & (self.SYN | self.FIN) else 0)) & 0xFFFFFFFF

    def exchange(self, request: bytes, response: bytes | None):
        self._send(True, self.PSH | self.ACK, request)
        if response is None:
            self._send(False, self.ACK)
        else:
            self._send(False, self.PSH | self.ACK, response)
            self._send(True, self.ACK)
        self.cap.ts += 0.05

    def close(self):
        self._send(True, self.FIN | self.ACK)
        self._send(False, self.FIN | self.ACK)
        self._send(True, self.ACK)
        self.cap.ts += 0.5


# ------------------------------------------------------------------------------------- Modbus/TCP

class Modbus:
    def __init__(self, unit: int = 1):
        self.tid = 0
        self.unit = unit

    def adu(self, pdu: bytes) -> bytes:
        return struct.pack("!HHHB", self.tid, 0, len(pdu) + 1, self.unit) + pdu

    def pair(self, req_pdu: bytes, resp_pdu: bytes) -> tuple[bytes, bytes]:
        self.tid += 1
        return self.adu(req_pdu), self.adu(resp_pdu)

    def read_holding(self, addr: int, values: list[int]):
        req = struct.pack("!BHH", 3, addr, len(values))
        resp = struct.pack("!BB", 3, 2 * len(values)) + b"".join(struct.pack("!H", v) for v in values)
        return self.pair(req, resp)

    def write_single(self, addr: int, value: int):
        pdu = struct.pack("!BHH", 6, addr, value)
        return self.pair(pdu, pdu)

    def write_multiple(self, addr: int, values: list[int]):
        req = struct.pack("!BHHB", 16, addr, len(values), 2 * len(values)) + b"".join(
            struct.pack("!H", v) for v in values)
        return self.pair(req, struct.pack("!BHH", 16, addr, len(values)))

    def diagnostics(self, sub: int, data: int = 0, echo: bool = True):
        pdu = struct.pack("!BHH", 8, sub, data)
        return self.pair(pdu, pdu if echo else b"")

    def read_device_id(self):
        req = bytes([43, 14, 1, 0])  # MEI type 14, basic identification, from object 0
        objs = [(0, b"Example Controls"), (1, b"EX-PLC-200"), (2, b"V2.4.1")]
        body = b"".join(bytes([i, len(v)]) + v for i, v in objs)
        resp = bytes([43, 14, 1, 0x81, 0, 0, len(objs)]) + body
        return self.pair(req, resp)


def modbus_session(cap, client, ops):
    s = Tcp(cap, client, "plc-modbus", 502)
    for req, resp in ops:
        s.exchange(req, resp)
    s.close()


# ------------------------------------------------------------------------------------- DNP3

def crc_dnp(data: bytes) -> bytes:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", ~crc & 0xFFFF)


class Dnp3:
    """Builds DNP3 link frames. master = address 1, outstation = address 10."""

    def __init__(self):
        self.app_seq = 0
        self.tp_seq = 0

    def _link(self, user_data: bytes, from_master: bool) -> bytes:
        ctrl = 0xC4 if from_master else 0x44  # DIR/PRM bits, function 4 = unconfirmed user data
        dst, src = (10, 1) if from_master else (1, 10)
        hdr = struct.pack("<BBBBHH", 0x05, 0x64, 5 + len(user_data), ctrl, dst, src)
        out = hdr + crc_dnp(hdr)
        for i in range(0, len(user_data), 16):
            block = user_data[i:i + 16]
            out += block + crc_dnp(block)
        return out

    def _frame(self, app: bytes, from_master: bool) -> bytes:
        tp = 0xC0 | (self.tp_seq & 0x3F)  # FIN + FIR
        self.tp_seq += 1
        return self._link(bytes([tp]) + app, from_master)

    def request(self, fc: int, objects: bytes = b"") -> tuple[bytes, bytes]:
        seq = self.app_seq & 0x0F
        self.app_seq += 1
        req = self._frame(bytes([0xC0 | seq, fc]) + objects, True)
        # Response: FC 129, IIN bytes 00 00, plus objects for a read.
        resp_objs = b""
        if fc == 1:
            # group 30 var 2 (16-bit analog input with flag), 4 points, start-stop qualifier
            resp_objs = bytes([30, 2, 0x00, 0, 3]) + b"".join(bytes([0x01]) + struct.pack("<h", v)
                                                              for v in (412, 398, 77, 1500))
        if fc in (3, 4, 5):
            resp_objs = objects  # echo the control object
        if fc == 13:
            resp_objs = bytes([52, 2, 0x07, 1]) + struct.pack("<H", 5000)  # time delay fine, 5 s
        resp = self._frame(bytes([0xC0 | seq, 129, 0x00, 0x00]) + resp_objs, False)
        return req, resp


# group 12 var 1 (CROB), qualifier 0x28 (2-byte count, 2-byte index), 1 object at index 3:
# control code 0x41 = pulse on + close, count 1, on 1000 ms, off 0, status 0
CROB = bytes([12, 1, 0x28]) + struct.pack("<HH", 1, 3) + bytes([0x41, 1]) + struct.pack("<II", 1000, 0) + b"\0"
CLASS0 = bytes([60, 1, 0x06])  # class 0 data, all points
UNSOL_CLASSES = bytes([60, 2, 0x06, 60, 3, 0x06, 60, 4, 0x06])


def dnp3_session(cap, client, calls):
    d = Dnp3()
    s = Tcp(cap, client, "rtu-dnp3", 20000)
    for fc, objs in calls:
        req, resp = d.request(fc, objs)
        s.exchange(req, resp)
    s.close()


# ------------------------------------------------------------------------------------- Siemens S7comm

def tpkt(payload: bytes) -> bytes:
    return struct.pack("!BBH", 3, 0, 4 + len(payload)) + payload


def cotp_cr() -> bytes:
    # Connection request, src ref 1, TPDU size 1024, src TSAP 0x0100, dst TSAP 0x0102 (rack 0 slot 2)
    params = bytes([0xC0, 1, 0x0A, 0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01, 0x02])
    body = bytes([0xE0, 0x00, 0x00, 0x00, 0x01, 0x00]) + params
    return tpkt(bytes([len(body)]) + body)


def cotp_cc() -> bytes:
    params = bytes([0xC0, 1, 0x0A, 0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01, 0x02])
    body = bytes([0xD0, 0x00, 0x01, 0x00, 0x01, 0x00]) + params
    return tpkt(bytes([len(body)]) + body)


class S7:
    def __init__(self):
        self.ref = 0x0100

    def _pdu(self, rosctr: int, params: bytes, data: bytes = b"", error: bool = False) -> bytes:
        hdr = struct.pack("!BBHHHH", 0x32, rosctr, 0, self.ref, len(params), len(data))
        if rosctr in (2, 3):
            hdr += b"\x00\x00"  # error class, error code
        return tpkt(b"\x02\xf0\x80" + hdr + params + data)

    def pair(self, params: bytes, data: bytes = b"", ack_params: bytes | None = None,
             ack_data: bytes = b"") -> tuple[bytes, bytes]:
        self.ref += 1
        req = self._pdu(1, params, data)
        ack = self._pdu(3, params[:1] if ack_params is None else ack_params, ack_data)
        return req, ack

    def setup(self):
        p = bytes([0xF0, 0x00]) + struct.pack("!HHH", 1, 1, 480)
        return self.pair(p, ack_params=p)

    def read_db(self, db: int, start_byte: int, length: int, value: bytes):
        item = bytes([0x12, 0x0A, 0x10, 0x02]) + struct.pack("!HH", length, db) + bytes([0x84]) + \
            (start_byte * 8).to_bytes(3, "big")
        p = bytes([0x04, 0x01]) + item
        d = bytes([0xFF, 0x04]) + struct.pack("!H", len(value) * 8) + value
        return self.pair(p, ack_params=bytes([0x04, 0x01]), ack_data=d)

    def plc_stop(self):
        p = bytes([0x29, 0, 0, 0, 0, 0, 9]) + b"P_PROGRAM"
        return self.pair(p)

    @staticmethod
    def _block_name(number: int) -> bytes:
        # "_" + block type "08" (OB) + 5-digit number + "P" (passive file system)
        return b"_08" + f"{number:05d}".encode() + b"P"

    def request_download(self, number: int):
        name = self._block_name(number)
        p = bytes([0x1A, 0, 1, 0, 0, 0, 0, 0, len(name)]) + name + bytes([13]) + b"1000062000062"
        return self.pair(p)

    def download_block(self, number: int, code: bytes):
        name = self._block_name(number)
        p = bytes([0x1B, 0, 1, 0, 0, 0, 0, 0, len(name)]) + name
        # The PLC asks for the block; here the request is followed by the code in the ack data.
        return self.pair(p, ack_params=bytes([0x1B, 0x00]),
                         ack_data=struct.pack("!HH", len(code), 0x00FB) + code)

    def download_ended(self, number: int):
        name = self._block_name(number)
        p = bytes([0x1C, 0, 1, 0, 0, 0, 0, 0, len(name)]) + name
        return self.pair(p)

    def start_upload(self, number: int):
        name = self._block_name(number)
        p = bytes([0x1D, 0, 0, 0, 0, 0, 0, 0, len(name)]) + name
        return self.pair(p, ack_params=bytes([0x1D, 0, 1, 0, 0, 0, 0, 7, 7]) + b"0000062")

    def upload(self, code: bytes):
        return self.pair(bytes([0x1E, 0, 0, 0, 0, 0, 0, 7]), ack_params=bytes([0x1E, 0x00]),
                         ack_data=struct.pack("!HH", len(code), 0x00FB) + code)

    def end_upload(self):
        return self.pair(bytes([0x1F, 0, 0, 0, 0, 0, 0, 7]))


def s7_session(cap, client, ops):
    s7 = S7()
    s = Tcp(cap, client, "plc-s7", 102)
    s.exchange(cotp_cr(), cotp_cc())
    s.exchange(*s7.setup())
    for op in ops:
        s.exchange(*op(s7))
    s.close()


FAKE_CODE = bytes(range(0x20, 0x60))  # not real PLC code, just filler bytes


# ------------------------------------------------------------------------------------- the samples

def normal_operations(cap: Capture):
    """What a quiet day looks like: polling, one setpoint change, an S7 read. Must raise no alerts."""
    mb = Modbus()
    for i in range(5):
        modbus_session(cap, "hmi-01", [mb.read_holding(0, [412, 398, 77, 1500, 0, 1])])
        cap.ts += 2
    modbus_session(cap, "hmi-02", [mb.write_single(10, 450), mb.read_holding(10, [450])])
    dnp3_session(cap, "hmi-01", [(1, CLASS0), (1, CLASS0), (20, UNSOL_CLASSES)])  # read, then enable unsolicited
    s7_session(cap, "hmi-02", [lambda s: s.read_db(1, 0, 2, b"\x01\xc2")])
    s7_session(cap, "ews-01", [lambda s: s.read_db(1, 2, 2, b"\x00\x07")])


def write_from_unknown(cap: Capture):
    mb = Modbus()
    modbus_session(cap, "unknown", [mb.read_holding(10, [450]), mb.write_multiple(10, [900, 900])])


def listen_only(cap: Capture):
    mb = Modbus()
    modbus_session(cap, "unknown", [mb.diagnostics(4, echo=False)])


def device_id_scan(cap: Capture):
    mb = Modbus()
    modbus_session(cap, "unknown", [mb.read_device_id()])


def dnp3_cold_restart(cap: Capture):
    dnp3_session(cap, "hmi-01", [(1, CLASS0), (13, b"")])


def dnp3_operate_unknown(cap: Capture):
    dnp3_session(cap, "unknown", [(5, CROB)])


def dnp3_disable_unsolicited(cap: Capture):
    dnp3_session(cap, "unknown", [(21, UNSOL_CLASSES)])


def s7_stop(cap: Capture):
    s7_session(cap, "unknown", [lambda s: s.plc_stop()])


def s7_download(cap: Capture):
    s7_session(cap, "ews-01", [
        lambda s: s.request_download(1),
        lambda s: s.download_block(1, FAKE_CODE),
        lambda s: s.download_ended(1),
    ])


def s7_upload(cap: Capture):
    s7_session(cap, "unknown", [
        lambda s: s.start_upload(1),
        lambda s: s.upload(FAKE_CODE),
        lambda s: s.end_upload(),
    ])


def read_from_office(cap: Capture):
    mb = Modbus()
    modbus_session(cap, "office-laptop", [mb.read_holding(0, [412, 398, 77, 1500])])


SAMPLES = [
    ("00-normal-operations.pcap", normal_operations),
    ("01-modbus-write-from-unknown-host.pcap", write_from_unknown),
    ("02-modbus-force-listen-only.pcap", listen_only),
    ("03-modbus-device-id-scan.pcap", device_id_scan),
    ("04-dnp3-cold-restart.pcap", dnp3_cold_restart),
    ("05-dnp3-operate-from-unknown-host.pcap", dnp3_operate_unknown),
    ("06-dnp3-disable-unsolicited.pcap", dnp3_disable_unsolicited),
    ("07-s7-plc-stop.pcap", s7_stop),
    ("08-s7-program-download.pcap", s7_download),
    ("09-s7-program-upload.pcap", s7_upload),
    ("10-modbus-read-from-office-network.pcap", read_from_office),
]


def main():
    for n, (name, build) in enumerate(SAMPLES):
        cap = Capture(seed=62443 + n, start=BASE_TS + 3600 * n)
        build(cap)
        cap.write(name)
        print(f"wrote samples/{name} ({len(cap.frames)} packets)")


if __name__ == "__main__":
    main()
