#!/usr/bin/env python3
"""
PCAP Network Analyzer
---------------------
Reads a .pcap capture and extracts a forensic summary: hosts, DNS
queries, HTTP requests, ports, and heuristic 'suspicious' indicators.

Usage:
    python3 analyzer.py samples/sample.pcap
    python3 analyzer.py samples/sample.pcap --json report.json
"""

import argparse
import json
import sys
from collections import Counter

import pyshark

SUSPICIOUS_TLDS = {".tk", ".top", ".xyz", ".gq", ".ml", ".cf"}
SUSPICIOUS_PORTS = {23, 2323, 4444, 1337, 31337, 6667}
LONG_DOMAIN_LEN = 40


class Analyzer:
    def __init__(self, pcap_path):
        self.pcap_path = pcap_path
        self.packet_count = 0
        self.talkers = Counter()
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.dns_queries = Counter()
        self.http_requests = []
        self.ports_seen = Counter()
        self.findings = []

    def run(self):
        cap = pyshark.FileCapture(self.pcap_path, keep_packets=False)
        try:
            for pkt in cap:
                self.packet_count += 1
                self._process(pkt)
        finally:
            cap.close()
        self._derive_findings()

    def _process(self, pkt):
        src = dst = None
        if hasattr(pkt, "ip"):
            src, dst = pkt.ip.src, pkt.ip.dst
        elif hasattr(pkt, "ipv6"):
            src, dst = pkt.ipv6.src, pkt.ipv6.dst
        if src and dst:
            self.src_ips[src] += 1
            self.dst_ips[dst] += 1
            self.talkers[f"{src} -> {dst}"] += 1

        for layer_name in ("tcp", "udp"):
            if hasattr(pkt, layer_name):
                layer = getattr(pkt, layer_name)
                try:
                    self.ports_seen[int(layer.dstport)] += 1
                except (AttributeError, ValueError):
                    pass

        if hasattr(pkt, "dns") and hasattr(pkt.dns, "qry_name"):
            self.dns_queries[pkt.dns.qry_name] += 1

        if hasattr(pkt, "http"):
            http = pkt.http
            host = getattr(http, "host", "")
            method = getattr(http, "request_method", "")
            uri = getattr(http, "request_uri", "")
            if method or uri:
                self.http_requests.append((host, method, uri))

    def _derive_findings(self):
        for port in sorted(self.ports_seen):
            if port in SUSPICIOUS_PORTS:
                self.findings.append(
                    f"Traffic to suspicious port {port} "
                    f"({self.ports_seen[port]} packets)"
                )
        for domain in self.dns_queries:
            d = domain.lower()
            if any(d.endswith(tld) for tld in SUSPICIOUS_TLDS):
                self.findings.append(f"DNS query to suspicious TLD: {domain}")
            if len(d) >= LONG_DOMAIN_LEN:
                self.findings.append(
                    f"Unusually long domain (possible DGA/tunnel): {domain}"
                )
        if self.http_requests:
            self.findings.append(
                f"{len(self.http_requests)} cleartext HTTP request(s) observed "
                f"(unencrypted)"
            )
        if not self.findings:
            self.findings.append(
                "No suspicious indicators flagged by current heuristics."
            )

    def print_report(self):
        line = "=" * 60
        print(line)
        print(f" PCAP ANALYSIS REPORT  -  {self.pcap_path}")
        print(line)
        print(f" Total packets: {self.packet_count}\n")
        self._print_top("TOP SOURCE IPs", self.src_ips)
        self._print_top("TOP DESTINATION IPs", self.dst_ips)
        self._print_top("TOP CONVERSATIONS", self.talkers)
        self._print_top("TOP DESTINATION PORTS", self.ports_seen)

        print("DNS QUERIES")
        if self.dns_queries:
            for name, n in self.dns_queries.most_common(15):
                print(f"   {n:>4}  {name}")
        else:
            print("   (none)")
        print()

        print("HTTP REQUESTS")
        if self.http_requests:
            for host, method, uri in self.http_requests[:15]:
                print(f"   {method:<5} {host}{uri}")
        else:
            print("   (none)")
        print()

        print("SUSPICIOUS INDICATORS")
        for f in self.findings:
            print(f"   [!] {f}")
        print(line)

    def _print_top(self, title, counter, n=10):
        print(title)
        if counter:
            for key, count in counter.most_common(n):
                print(f"   {count:>4}  {key}")
        else:
            print("   (none)")
        print()

    def to_dict(self):
        return {
            "pcap": self.pcap_path,
            "packet_count": self.packet_count,
            "top_source_ips": self.src_ips.most_common(10),
            "top_dest_ips": self.dst_ips.most_common(10),
            "top_conversations": self.talkers.most_common(10),
            "top_dest_ports": self.ports_seen.most_common(10),
            "dns_queries": self.dns_queries.most_common(),
            "http_requests": self.http_requests,
            "findings": self.findings,
        }


def main():
    parser = argparse.ArgumentParser(description="PCAP Network Analyzer")
    parser.add_argument("pcap", help="Path to the .pcap file to analyze")
    parser.add_argument("--json", help="Optional path to write a JSON report")
    args = parser.parse_args()

    analyzer = Analyzer(args.pcap)
    try:
        analyzer.run()
    except FileNotFoundError:
        print(f"Error: file not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    analyzer.print_report()

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(analyzer.to_dict(), fh, indent=2)
        print(f"\nJSON report written to {args.json}")


if __name__ == "__main__":
    main()
