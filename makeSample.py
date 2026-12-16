import ipaddress
import struct
from pathlib import Path

outputFile = Path(__file__).resolve().parent / "samples" / "demoCapture.pcap"
startTime = 1_797_300_000

routerIp, laptopIp, serverIp, intruderIp = ("192.168.1.1", "192.168.1.10",
                                            "192.168.1.20", "192.168.1.66")
webIp, oldSiteIp = "198.51.100.10", "203.0.113.80"
macAddresses = {routerIp: "020000000001", laptopIp: "020000000010",
                serverIp: "020000000020", intruderIp: "020000000066"}
finFlag, synFlag, rstFlag, pshFlag, ackFlag = 0x01, 0x02, 0x04, 0x08, 0x10

frames = []


def rawIp(address):
    return ipaddress.ip_address(address).packed


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(time, src, dst, kind, body):
    frame = (bytes.fromhex(macAddresses.get(dst, macAddresses[routerIp])) +
             bytes.fromhex(macAddresses.get(src, macAddresses[routerIp])) +
             struct.pack("!H", kind) + body)
    frames.append((time, frame.ljust(60, b"\x00")))


def ipPacket(time, src, dst, protocol, body):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000,
                         64, protocol, 0, rawIp(src), rawIp(dst))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    ethernet(time, src, dst, 0x0800, header + body)


def withChecksum(src, dst, protocol, segment, position):
    pseudoHeader = rawIp(src) + rawIp(dst) + struct.pack("!BBH", 0, protocol, len(segment))
    value = checksum(pseudoHeader + segment) or 0xFFFF
    return segment[:position] + struct.pack("!H", value) + segment[position + 2:]


def tcp(time, src, dst, srcPort, dstPort, flags, seq, ack, data=b""):
    segment = struct.pack("!HHIIBBHHH", srcPort, dstPort, seq, ack, 0x50, flags,
                          64240, 0, 0) + data
    ipPacket(time, src, dst, 6, withChecksum(src, dst, 6, segment, 16))


def udp(time, src, dst, srcPort, dstPort, data):
    segment = struct.pack("!HHHH", srcPort, dstPort, 8 + len(data), 0) + data
    ipPacket(time, src, dst, 17, withChecksum(src, dst, 17, segment, 6))


def dns(time, number, name, answer):
    question = b"".join(bytes([len(part)]) + part.encode()
                        for part in name.split(".")) + b"\x00\x00\x01\x00\x01"
    port = 50000 + number
    udp(time, laptopIp, routerIp, port, 53,
        struct.pack("!HHHHHH", number, 0x0100, 1, 0, 0, 0) + question)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + rawIp(answer)
    udp(time + 0.02, routerIp, laptopIp, 53, port,
        struct.pack("!HHHHHH", number, 0x8180, 1, 1, 0, 0) + question + record)


def conversation(time, client, server, srcPort, dstPort, request, reply):
    tcp(time, client, server, srcPort, dstPort, synFlag, 1000, 0)
    tcp(time + .03, server, client, dstPort, srcPort, synFlag | ackFlag, 5000, 1001)
    tcp(time + .06, client, server, srcPort, dstPort, ackFlag, 1001, 5001)
    tcp(time + .08, client, server, srcPort, dstPort, pshFlag | ackFlag, 1001, 5001,
        request)
    end = 1001 + len(request)
    tcp(time + .12, server, client, dstPort, srcPort, pshFlag | ackFlag, 5001, end,
        reply)
    done = 5001 + len(reply)
    tcp(time + .15, client, server, srcPort, dstPort, finFlag | ackFlag, end, done)
    tcp(time + .18, server, client, dstPort, srcPort, finFlag | ackFlag, done, end + 1)
    tcp(time + .20, client, server, srcPort, dstPort, ackFlag, end + 1, done + 1)


def arp(time, operation, senderMac, senderIp, targetMac, targetIp):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
    body += bytes.fromhex(senderMac) + rawIp(senderIp)
    body += bytes.fromhex(targetMac) + rawIp(targetIp)
    destination = "ff" * 6 if operation == 1 else targetMac
    frame = bytes.fromhex(destination + senderMac) + b"\x08\x06" + body
    frames.append((time, frame.ljust(60, b"\x00")))


def build():
    frames.clear()
    arp(0.0, 1, macAddresses[laptopIp], laptopIp, "00" * 6, routerIp)
    arp(0.01, 2, macAddresses[routerIp], routerIp, macAddresses[laptopIp], laptopIp)
    for i, name in enumerate(["example.com", "example.org", "example.com",
                              "example.net"]):
        dns(0.5 + i, i + 1, name, webIp)
    for i in range(6):
        noise = bytes((i * 31 + n * 7) % 256 for n in range(900))
        conversation(1.0 + i, laptopIp, webIp, 51000 + i, 443, noise[:300], noise)
    for i in range(3):
        for kind, src, dst in ((8, laptopIp, routerIp), (0, routerIp, laptopIp)):
            echo = struct.pack("!BBHHH", kind, 0, 0, 1, i) + b"ping" * 8
            echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
            ipPacket(8.0 + i + (0.01 if kind == 0 else 0), src, dst, 1, echo)
    conversation(12.0, laptopIp, oldSiteIp, 52000, 80,
                 b"GET / HTTP/1.1\r\nHost: old.example\r\n\r\n",
                 b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
             995, 1433, 3306, 3389, 5900, 8080]
    for i, port in enumerate(ports):
        time = 20.0 + i * 0.1
        tcp(time, intruderIp, serverIp, 40000 + i, port, synFlag, 100, 0)
        if port in (22, 80):
            tcp(time + .01, serverIp, intruderIp, port, 40000 + i,
                synFlag | ackFlag, 900, 101)
            tcp(time + .02, intruderIp, serverIp, 40000 + i, port, rstFlag, 101, 0)
        else:
            tcp(time + .01, serverIp, intruderIp, port, 40000 + i,
                rstFlag | ackFlag, 0, 101)
    for i in range(3):
        arp(30.0 + i, 2, macAddresses[intruderIp], routerIp,
            macAddresses[laptopIp], laptopIp)


def save(path):
    build()
    with open(path, "wb") as file:
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, frame in sorted(frames, key=lambda item: item[0]):
            stamp = startTime * 1_000_000 + round(offset * 1_000_000)
            seconds, micro = divmod(stamp, 1_000_000)
            file.write(struct.pack("<IIII", seconds, micro, len(frame), len(frame)))
            file.write(frame)


if __name__ == "__main__":
    outputFile.parent.mkdir(exist_ok=True)
    save(outputFile)
    print(f"Wrote {len(frames)} simulated packets to {outputFile.name}")
