"""Builds tests/sample.pcap: two Modbus requests (read, write) and one web request."""
import warnings
warnings.filterwarnings("ignore")

from scapy.all import Ether, IP, TCP, Raw, wrpcap

def modbus(tid, func, data):
    # MBAP header: transaction id, protocol id 0, length, unit id; then function code and data
    return (tid.to_bytes(2, "big") + b"\x00\x00" +
            (len(data) + 2).to_bytes(2, "big") + b"\x01" + bytes([func]) + data)

def pkt(dport, payload):
    return (Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / 
            IP(src="10.0.0.5", dst="10.0.0.9") /
            TCP(sport=40000, dport=dport, flags="PA") / Raw(payload))

packets = [
    pkt(502, modbus(1, 3, b"\x00\x00\x00\x01")),   # read holding registers
    pkt(502, modbus(2, 6, b"\x00\x01\x00\x03")),   # write single register
    pkt(80, b"GET / HTTP/1.0\r\n\r\n"),            # not Modbus
    Ether(bytes(pkt(80, b"x"))[:30]),                # truncated: cut inside the IP header
    
]
wrpcap("tests/sample.pcap", packets, linktype=1)  # linktype 1 = Ethernet
print(f"wrote {len(packets)} packets")
