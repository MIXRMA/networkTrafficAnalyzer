import ipaddress
import struct
from dataclasses import dataclass

maxPacket = 10_000_000
supportedLinks = {0, 1, 12, 14, 101, 108, 113, 228, 229, 276}


@dataclass
class Packet:
    time: float = 0.0
    length: int = 0
    protocol: str = "Other"
    src: str = ""
    dst: str = ""
    srcPort: int = 0
    dstPort: int = 0
    flags: int = 0
    payload: int = 0
    dnsName: str = ""
    arpIp: str = ""
    arpMac: str = ""


def readCapture(path, warnings):
    with open(path, "rb") as file:
        magic = file.read(4)
        file.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from readPcapng(file, warnings)
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1",
                       b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from readPcap(file, warnings)
        else:
            raise ValueError("This is not a .pcap or .pcapng capture file.")


def readPcap(file, warnings):
    header = file.read(24)
    if len(header) < 24:
        raise ValueError("The capture file header is incomplete.")
    order = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = header[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    link = struct.unpack(order + "I", header[20:24])[0] & 0xFFFF
    divisor = 1e9 if nano else 1e6

    while True:
        record = file.read(16)
        if not record:
            return
        if len(record) == 16:
            seconds, fraction, size, wireLength = struct.unpack(order + "IIII", record)
            if size <= maxPacket:
                data = file.read(size)
                if len(data) == size:
                    yield seconds + fraction / divisor, link, data, wireLength
                    continue
        warnings.append("The file ends early or is damaged; "
                        "only the complete packets were analysed.")
        return


def readPcapng(file, warnings):
    order = "<"
    interfaces = []
    while True:
        start = file.read(8)
        if not start:
            return
        if len(start) < 8:
            break
        if start[:4] == b"\x0a\x0d\x0d\x0a":
            mark = file.read(4)
            order = "<" if mark == b"\x4d\x3c\x2b\x1a" else ">"
            file.seek(-4, 1)
            interfaces = []
        kind, total = struct.unpack(order + "II", start)
        if total < 12 or total > maxPacket:
            break
        body = file.read(total - 8)
        if len(body) < total - 8:
            break
        body = body[:-4]

        if kind == 1 and len(body) >= 8:
            link = struct.unpack(order + "H", body[:2])[0]
            interfaces.append((link, timeUnits(body[8:], order)))
        elif kind == 6 and len(body) >= 20:
            number, high, low, size, wireLength = struct.unpack(order + "IIIII", body[:20])
            if number < len(interfaces):
                link, units = interfaces[number]
                yield ((high << 32) | low) / units, link, body[20:20 + size], wireLength
        elif kind == 3 and len(body) >= 4 and interfaces:
            wireLength = struct.unpack(order + "I", body[:4])[0]
            yield 0.0, interfaces[0][0], body[4:4 + wireLength], wireLength
    warnings.append("The file ends early or is damaged; "
                    "only the complete packets were analysed.")


def timeUnits(options, order):
    position = 0
    while position + 4 <= len(options):
        code, size = struct.unpack(order + "HH", options[position:position + 4])
        if code == 0:
            break
        if code == 9 and size >= 1 and position + 4 < len(options):
            value = options[position + 4]
            return 2 ** (value & 0x7F) if value & 0x80 else 10 ** value
        position += 4 + (size + 3) // 4 * 4
    return 10 ** 6


def decode(time, link, data, wireLength):
    packet = Packet(time=time, length=wireLength)
    try:
        decodeLink(packet, link, data)
    except (IndexError, ValueError, struct.error):
        pass
    return packet


def decodeLink(packet, link, data):
    if link == 1:
        kind, rest = struct.unpack("!H", data[12:14])[0], data[14:]
        while kind in (0x8100, 0x88A8):
            kind, rest = struct.unpack("!H", rest[2:4])[0], rest[4:]
    elif link == 113:
        kind, rest = struct.unpack("!H", data[14:16])[0], data[16:]
    elif link == 276:
        kind, rest = struct.unpack("!H", data[0:2])[0], data[20:]
    elif link in (0, 108, 12, 14, 101, 228, 229):
        rest = data[4:] if link in (0, 108) else data
        kind = {4: 0x0800, 6: 0x86DD}.get(rest[0] >> 4, 0)
    else:
        return

    if kind == 0x0800:
        decodeIpv4(packet, rest)
    elif kind == 0x86DD:
        decodeIpv6(packet, rest)
    elif kind == 0x0806:
        decodeArp(packet, rest)


def decodeIpv4(packet, data):
    size = (data[0] & 0x0F) * 4
    if size < 20 or len(data) < 20:
        return
    total = struct.unpack("!H", data[2:4])[0]
    fragment = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    packet.src = str(ipaddress.ip_address(data[12:16]))
    packet.dst = str(ipaddress.ip_address(data[16:20]))
    if total >= size:
        data = data[:total]
    decodeTransport(packet, data[9], data[size:], fragment == 0)


def decodeIpv6(packet, data):
    if len(data) < 40:
        return
    length = struct.unpack("!H", data[4:6])[0]
    kind = data[6]
    packet.src = str(ipaddress.ip_address(data[8:24]))
    packet.dst = str(ipaddress.ip_address(data[24:40]))
    rest = data[40:40 + length] if length else data[40:]
    firstFragment = True
    while kind in (0, 43, 44, 51, 60):
        if kind == 44:
            firstFragment = struct.unpack("!H", rest[2:4])[0] >> 3 == 0
            size = 8
        elif kind == 51:
            size = (rest[1] + 2) * 4
        else:
            size = (rest[1] + 1) * 8
        kind, rest = rest[0], rest[size:]
    decodeTransport(packet, kind, rest, firstFragment)


def decodeTransport(packet, number, data, firstFragment):
    names = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
    packet.protocol = names.get(number, "Other")
    if not firstFragment:
        return
    if number == 6 and len(data) >= 20:
        packet.srcPort, packet.dstPort = struct.unpack("!HH", data[:4])
        packet.flags = data[13]
        packet.payload = max(0, len(data) - (data[12] >> 4) * 4)
    elif number == 17 and len(data) >= 8:
        packet.srcPort, packet.dstPort = struct.unpack("!HH", data[:4])
        packet.payload = len(data) - 8
        if packet.dstPort == 53:
            packet.dnsName = dnsQueryName(data[8:])


def dnsQueryName(data):
    if len(data) < 13 or data[2] & 0x80 or data[4:6] == b"\x00\x00":
        return ""
    labels, position = [], 12
    while position < len(data) and len(labels) < 64:
        size = data[position]
        if size == 0:
            return ".".join(labels)
        if size > 63:
            break
        labels.append(data[position + 1:position + 1 + size].decode("ascii", "replace"))
        position += 1 + size
    return ""


def decodeArp(packet, data):
    packet.protocol = "ARP"
    if len(data) < 28 or data[4] != 6 or data[5] != 4:
        return
    packet.arpMac = ":".join(f"{byte:02x}" for byte in data[8:14])
    packet.arpIp = str(ipaddress.ip_address(data[14:18]))
    packet.src = packet.arpIp
    packet.dst = str(ipaddress.ip_address(data[24:28]))
