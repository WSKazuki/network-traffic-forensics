cd ~/security-projects/network-traffic-forensics

cat > README.md << 'EOF'
# Network Traffic Forensics — PCAP Analyzer

A command-line forensic tool that parses `.pcap` capture files and produces an
investigation-ready summary of network activity, including a set of heuristic
indicators for suspicious traffic.

## Objective

Given a packet capture (exported from Wireshark or `tcpdump`), quickly answer:
who is talking to whom, what domains were resolved, what cleartext HTTP requests
were made, which ports were contacted, and are there indicators worth investigating.

## Detection heuristics

The analyzer flags:

- Traffic to suspicious ports (`4444`, `1337`, `31337`, `6667`, telnet) — common C2 / reverse-shell / IRC-botnet ports
- DNS queries to high-abuse TLDs (`.tk`, `.top`, `.xyz`, `.gq`, `.ml`, `.cf`) — frequently used by malware infrastructure
- Unusually long domain names (>= 40 chars) — possible DGA or DNS-tunneling exfiltration
- Cleartext HTTP requests — unencrypted traffic exposure

Heuristics are defined as plain constants at the top of `analyzer.py` and are
intended to be tuned as detection knowledge grows.

## Tools used

- Python 3
- pyshark (Python wrapper around the tshark engine)
- scapy (used to synthesize the reproducible sample capture)
- tshark / Wireshark (underlying packet-dissection engine)

## Setup

    git clone https://github.com/<your-username>/network-traffic-forensics.git
    cd network-traffic-forensics
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

`tshark` must be installed and on PATH (`sudo apt install tshark` on Debian/Ubuntu).

## Usage

Generate the bundled sample capture (no external download needed):

    python3 make_sample.py

Analyze a capture:

    python3 analyzer.py samples/sample.pcap

Optionally write a JSON report:

    python3 analyzer.py samples/sample.pcap --json report.json

## Example output

    ============================================================
     PCAP ANALYSIS REPORT  -  samples/sample.pcap
    ============================================================
     Total packets: 5

    SUSPICIOUS INDICATORS
       [!] Traffic to suspicious port 4444 (1 packets)
       [!] DNS query to suspicious TLD: freebonus.tk
       [!] Unusually long domain (possible DGA/tunnel): aaaa...example.net
       [!] 1 cleartext HTTP request(s) observed (unencrypted)
    ============================================================

## Project structure

    network-traffic-forensics/
    ├── analyzer.py        # main analysis tool
    ├── make_sample.py     # generates a reproducible sample capture
    ├── requirements.txt
    ├── samples/           # capture files (sample is generated, not committed)
    └── README.md

## Roadmap

- Geo/ASN enrichment of destination IPs
- TLS SNI extraction for encrypted-traffic visibility
- Beaconing detection (regular-interval connections)

## Disclaimer

For educational and authorized analysis only. Analyze only captures you are
permitted to inspect.
EOF

