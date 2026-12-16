import argparse
import os
import signal
import subprocess
import sys
from collections import Counter, deque
from pathlib import Path

from packetReader import decode, readCapture, supportedLinks

sampleCapture = Path(__file__).resolve().parent / "samples" / "demoCapture.pcap"

services = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            67: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
            443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
            5353: "mDNS"}

clearTextPorts = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP"}

synFlag, ackFlag = 0x02, 0x10
severityOrder = {"HIGH": 0, "MEDIUM": 1}

advice = {
    "Port scan": "Find out who owns the source device; block it if unexpected.",
    "Possible ARP spoofing": "Check which MAC address is the real device. "
                             "A replaced device can also cause this.",
    "Unencrypted": "Use the encrypted version (HTTPS, SSH, SFTP, etc.).",
}


def safe(text, limit=200):
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:limit]


def serviceName(packet):
    if packet.protocol == "UDP" and 443 in (packet.srcPort, packet.dstPort):
        return "QUIC"
    for port in (packet.dstPort, packet.srcPort):
        if port in services:
            return services[port]
    return ""


class Analysis:
    def __init__(self):
        self.packetCount = self.totalBytes = 0
        self.firstTime = self.lastTime = None
        self.protocols, self.serviceCounts = Counter(), Counter()
        self.senders, self.conversations = Counter(), Counter()
        self.dnsNames = Counter()
        self.synAttempts = {}
        self.openPorts = {}
        self.arpTable = {}
        self.clearTextSeen = {}
        self.unsupportedLinks = set()

    def add(self, packet):
        self.packetCount += 1
        self.totalBytes += packet.length
        if self.firstTime is None:
            self.firstTime = self.lastTime = packet.time
        self.firstTime = min(self.firstTime, packet.time)
        self.lastTime = max(self.lastTime, packet.time)
        self.protocols[packet.protocol] += 1
        if packet.src:
            self.senders[packet.src] += packet.length
            if packet.protocol != "ARP":
                pair = tuple(sorted((packet.src, packet.dst)))
                self.conversations[pair] += packet.length
        if packet.payload and serviceName(packet):
            self.serviceCounts[serviceName(packet)] += 1
        if packet.dnsName:
            self.dnsNames[packet.dnsName.lower()] += 1
        if packet.arpIp and packet.arpIp != "0.0.0.0":
            macs = self.arpTable.setdefault(packet.arpIp, {})
            macs.setdefault(packet.arpMac, packet.time)
        if packet.protocol == "TCP":
            self.addTcp(packet)

    def addTcp(self, packet):
        if packet.flags & synFlag and not packet.flags & ackFlag:
            attempts = self.synAttempts.setdefault((packet.src, packet.dst), [])
            attempts.append((packet.time, packet.dstPort))
        elif packet.flags & synFlag:
            self.openPorts.setdefault((packet.dst, packet.src), set()).add(packet.srcPort)

        if not packet.payload:
            return
        if packet.dstPort in clearTextPorts:
            key = (packet.src, packet.dst, packet.dstPort)
        elif packet.srcPort in clearTextPorts:
            key = (packet.dst, packet.src, packet.srcPort)
        else:
            return
        self.clearTextSeen.setdefault(key, [0, packet.time])[0] += 1

    def portScans(self, limit, window=60):
        alerts = []
        for (source, target), attempts in self.synAttempts.items():
            recent, ports = deque(), Counter()
            most, started = 0, 0.0
            for time, port in sorted(attempts):
                recent.append((time, port))
                ports[port] += 1
                while time - recent[0][0] > window:
                    _, old = recent.popleft()
                    ports[old] -= 1
                    if not ports[old]:
                        del ports[old]
                if len(ports) > most:
                    most, started = len(ports), recent[0][0]
            if most >= limit:
                replied = sorted(self.openPorts.get((source, target), set()))
                text = ", ".join(map(str, replied[:10])) or "none seen"
                alerts.append(("HIGH", "Port scan", started,
                               f"{source} probed {most} ports on {target}. "
                               f"Ports that replied as open: {text}"))
        return alerts

    def arpConflicts(self):
        alerts = []
        for ip, macs in self.arpTable.items():
            if len(macs) > 1:
                detail = (f"{ip} is claimed by {len(macs)} devices: "
                          f"{', '.join(list(macs)[:4])}")
                alerts.append(("HIGH", "Possible ARP spoofing",
                               sorted(macs.values())[1], detail))
        return alerts

    def unencryptedTraffic(self):
        alerts = []
        for (client, server, port), (count, time) in self.clearTextSeen.items():
            alerts.append(("MEDIUM", f"Unencrypted {clearTextPorts[port]}", time,
                           f"{client} <-> {server} port {port}: {count} data "
                           f"packet(s) readable by anyone on the path"))
        return alerts

    def alerts(self, scanLimit):
        found = (self.portScans(scanLimit) + self.arpConflicts()
                 + self.unencryptedTraffic())
        return sorted(found, key=lambda alert: (severityOrder[alert[0]], alert[2]))


def analyse(path):
    result, warnings = Analysis(), []
    for time, link, data, wireLength in readCapture(path, warnings):
        if link not in supportedLinks:
            result.unsupportedLinks.add(link)
        result.add(decode(time, link, data, wireLength))
    if result.unsupportedLinks:
        warnings.append(f"Link type(s) {sorted(result.unsupportedLinks)} are not "
                        "supported, so those packets show as 'Other'.")
    return result, warnings


def showTable(title, rows, unit):
    print(f"\n{title}")
    print("-" * 64)
    if not rows:
        print("Nothing to show.")
    for name, value in rows:
        print(f"{safe(name, 47):<48}{value:>10} {unit}".rstrip())


def printReport(path, result, warnings, scanLimit):
    print("=" * 64)
    print(" NETWORK TRAFFIC REPORT")
    print("=" * 64)
    print(f"File      : {safe(path.name)}")
    if path.resolve() == sampleCapture:
        print("Note      : this is SIMULATED demo traffic, not a real network")
    print(f"Packets   : {result.packetCount}")
    print(f"Data      : {result.totalBytes} bytes")
    print(f"Duration  : {result.lastTime - result.firstTime:.1f} seconds")
    for warning in warnings:
        print(f"Warning   : {warning}")

    alerts = result.alerts(scanLimit)
    print(f"\nALERTS ({len(alerts)})")
    print("-" * 64)
    if not alerts:
        print("No alerts. This does not prove the network is safe.")
    for severity, rule, time, detail in alerts:
        key = "Unencrypted" if rule.startswith("Unencrypted") else rule
        print(f"[{severity}] {rule} (at +{time - result.firstTime:.1f} s)")
        print(f"    Detail : {safe(detail)}")
        print(f"    Action : {advice[key]}")

    showTable("PROTOCOLS", result.protocols.most_common(), "packets")
    showTable("SERVICES (data packets, guessed from port numbers)",
              result.serviceCounts.most_common(8), "packets")
    showTable("TOP SENDERS", result.senders.most_common(5), "bytes")
    showTable("TOP CONVERSATIONS",
              [(f"{a} <-> {b}", n) for (a, b), n in result.conversations.most_common(5)],
              "bytes")
    showTable("DNS NAMES LOOKED UP (number of queries)",
              result.dnsNames.most_common(10), "")


def captureLive(seconds, interface, output):
    if os.geteuid() != 0:
        sys.exit("Live capture needs administrator rights. Run:\n"
                 f"    sudo python3 trafficAnalyzer.py --live {seconds}")
    command = ["tcpdump", "-i", interface, "-p", "-U", "-w", "-"]
    print(f"Capturing on {interface} for {seconds} seconds. "
          "Browse a website or two...")
    try:
        with open(output, "wb") as file:
            process = subprocess.Popen(command, stdout=file,
                                       stderr=subprocess.PIPE, text=True)
            try:
                errors = process.communicate(timeout=seconds)[1]
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                process.send_signal(signal.SIGINT)
                errors = process.communicate()[1]
    except OSError as error:
        sys.exit(f"Capture failed: {error}")
    if "SUDO_UID" in os.environ:
        os.chown(output, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    if process.returncode:
        sys.exit(f"Capture failed: {errors.strip()}")
    print(f"Saved to {output.name} (keep this file private).\n")
    return output


def listInterfaces():
    try:
        subprocess.run(["tcpdump", "-D"], check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Could not list interfaces: {error}")


def positiveInt(text):
    number = int(text)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyse network traffic.")
    parser.add_argument("capture", nargs="?", type=Path,
                        help=".pcap or .pcapng file (default: the demo capture)")
    parser.add_argument("--live", type=positiveInt, metavar="SECONDS",
                        help="capture live traffic first (needs sudo)")
    parser.add_argument("--iface", default="en0",
                        help="network interface for --live (en0)")
    parser.add_argument("--listInterfaces", action="store_true",
                        help="show interface names for --iface")
    parser.add_argument("--scanPorts", type=positiveInt, default=15,
                        help="ports within 60 s that count as a scan (15)")
    args = parser.parse_args(argv)

    if args.listInterfaces:
        listInterfaces()
        return
    if args.live and args.capture:
        parser.error("choose a capture file or --live, not both")

    path = args.capture or sampleCapture
    if args.live:
        path = captureLive(args.live, args.iface, Path("liveCapture.pcap"))

    try:
        result, warnings = analyse(path)
    except (OSError, ValueError) as error:
        sys.exit(f"Could not read the capture: {error}")
    if not result.packetCount:
        hint = " Check the interface name with --listInterfaces." if args.live else ""
        sys.exit("The capture file contains no packets." + hint)
    printReport(path, result, warnings, args.scanPorts)


if __name__ == "__main__":
    main()
