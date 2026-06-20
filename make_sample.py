#!/usr/bin/env python3
"""Generate a valid sample.pcap with mixed, analyzable traffic."""
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap

pkts = []

# --- Normal-looking DNS query ---
pkts.append(
    Ether() / IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=51000, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="example.com"))
)

# --- Cleartext HTTP GET request ---
http_get = (
    "GET /index.html HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "User-Agent: curl/8.0\r\n\r\n"
)
pkts.append(
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") /
    TCP(sport=44000, dport=80, flags="PA") / Raw(load=http_get)
)

# --- Suspicious: DNS query to a sketchy TLD ---
pkts.append(
    Ether() / IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=51001, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="freebonus.tk"))
)

# --- Suspicious: very long domain (possible DGA / tunneling) ---
pkts.append(
    Ether() / IP(src="192.168.1.10", dst="8.8.8.8") /
    UDP(sport=51002, dport=53) /
    DNS(rd=1, qd=DNSQR(qname="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.net"))
)

# --- Suspicious: traffic to a common C2/metasploit port (4444) ---
pkts.append(
    Ether() / IP(src="192.168.1.10", dst="45.33.32.156") /
    TCP(sport=44010, dport=4444, flags="S")
)

wrpcap("samples/sample.pcap", pkts)
print(f"Wrote samples/sample.pcap with {len(pkts)} packets")
