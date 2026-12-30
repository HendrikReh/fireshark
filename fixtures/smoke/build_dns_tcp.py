"""Generate bounded DNS/TCP observations and controls from synthetic packets."""
import struct
from pathlib import Path

from build_checksums import packet, write
from build_dns import answer, name


def message(response=False):
    flags = 0x8180 if response else 0x0100
    body = struct.pack(">6H", 0x1234, flags, 1, int(response), 0, 0)
    body += name("example.test") + struct.pack(">HH", 1, 1)
    if response:
        body += answer(1, bytes([192, 0, 2, 42]))
    return struct.pack(">H", len(body)) + body


def segment(data, port, seq=1, response=False, cut=0, version=4, server=53):
    src, dst = (server, port) if response else (port, server)
    ack = 1 + len(message()) if response else 1
    tcp = struct.pack(">HHIIHHHH", src, dst, seq, ack, 0x5018, 4096, 0, 0)
    frame, cut = packet(version, 6, tcp + data, cut=cut)
    if response:
        # Swapping address pairs preserves both checksums.
        frame = frame[6:12] + frame[:6] + frame[12:26] + frame[30:34] + frame[26:30] + frame[34:]
    return frame, cut


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    q = message()
    frames = [
        segment(q, 40000),
        segment(message(True), 40000, response=True),
        segment(q[:1], 40001),
        segment(q[1:], 40001, seq=2),
        segment(q[:18], 40002),
        segment(q[18:], 40002, seq=19),
        segment(q + q, 40003),
        segment(q, 40004, cut=2),
        segment(q, 40005, server=8053),
        segment(q, 40006, version=6),
    ]
    write(root / "dns-tcp.pcap", frames)
    for (frame, _), suffix in zip(frames, ("dns", "dns_response")):
        (root.parent / "bytes" / f"ethernet_ipv4_tcp_{suffix}.bin").write_bytes(frame)
