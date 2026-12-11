"""Offline integration fixture: only lab.vpsspeedup.test, loopback-only; no forwarding."""

import socket
import struct
from pathlib import Path

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.9", 53))
    while True:
        data, peer = s.recvfrom(4096)
        if len(data) < 17:
            continue
        pos = 12
        labels = []
        try:
            while data[pos] and data[pos] <= 63:
                length = data[pos]
                labels.append(data[pos + 1 : pos + 1 + length])
                pos += length + 1
            if data[pos] != 0:
                continue
            pos += 1
            typ, cl = struct.unpack_from("!HH", data, pos)
            question = data[12 : pos + 4]
        except (IndexError, struct.error):
            continue
        known = b".".join(labels).lower() == b"lab.vpsspeedup.test"
        positive = known and typ == 1 and cl == 1
        if positive:
            with Path("/run/ci-upstream-A").open("ab") as count:
                count.write(b".")
        answer = (
            struct.pack("!HHHIH4s", 0xC00C, 1, 1, 60, 4, socket.inet_aton("192.0.2.42"))
            if positive
            else b""
        )
        s.sendto(
            data[:2]
            + struct.pack("!HHHHH", 0x8580 if known else 0x8583, 1, int(positive), 0, 0)
            + question
            + answer,
            peer,
        )
