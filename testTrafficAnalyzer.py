import struct
import tempfile
import unittest
from pathlib import Path

from makeSample import save
from packetReader import Packet, decode
from trafficAnalyzer import Analysis, analyse, synFlag


def synPacket(port, time=0.0):
    return Packet(time=time, protocol="TCP", src="10.0.0.1", dst="10.0.0.2",
                  srcPort=40000, dstPort=port, flags=synFlag)


class SampleTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "test.pcap"
        save(self.path)

    def tearDown(self):
        self.folder.cleanup()

    def testAllPacketsAreRead(self):
        result, warnings = analyse(self.path)
        self.assertEqual((result.packetCount, warnings), (117, []))

    def testThreeAlerts(self):
        result, _ = analyse(self.path)
        self.assertEqual([alert[1] for alert in result.alerts(15)],
                         ["Port scan", "Possible ARP spoofing", "Unencrypted HTTP"])

    def testDnsNames(self):
        result, _ = analyse(self.path)
        self.assertEqual(result.dnsNames["example.com"], 2)

    def testTruncatedFileGivesAWarning(self):
        self.path.write_bytes(self.path.read_bytes()[:-7])
        result, warnings = analyse(self.path)
        self.assertEqual(result.packetCount, 116)
        self.assertEqual(len(warnings), 1)

    def testNotACaptureFile(self):
        self.path.write_text("hello")
        with self.assertRaises(ValueError):
            analyse(self.path)


class DetectionTests(unittest.TestCase):
    def scans(self, packets):
        result = Analysis()
        for packet in packets:
            result.add(packet)
        return result.portScans(limit=15)

    def testFifteenPortsIsAScan(self):
        self.assertEqual(len(self.scans([synPacket(p) for p in range(15)])), 1)

    def testFourteenPortsIsNot(self):
        self.assertEqual(self.scans([synPacket(p) for p in range(14)]), [])

    def testManyConnectionsToOnePortIsNot(self):
        self.assertEqual(self.scans([synPacket(443) for _ in range(100)]), [])

    def testVerySlowProbingIsMissed(self):
        self.assertEqual(self.scans([synPacket(p, p * 100.0) for p in range(20)]), [])


class DecodingTests(unittest.TestCase):
    def testGarbageDoesNotCrash(self):
        for data in (b"", b"\x00" * 5, b"\xff" * 80):
            self.assertIsInstance(decode(0.0, 1, data, len(data)), Packet)

    def testVlanTaggedArp(self):
        arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, b"\x02" * 6,
                          bytes([10, 0, 0, 1]), b"\x00" * 6, bytes([10, 0, 0, 2]))
        frame = b"\x00" * 12 + b"\x81\x00\x00\x05\x08\x06" + arp
        self.assertEqual(decode(0.0, 1, frame, len(frame)).arpIp, "10.0.0.1")


if __name__ == "__main__":
    unittest.main()
