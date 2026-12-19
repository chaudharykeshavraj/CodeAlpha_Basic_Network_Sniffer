#!/usr/bin/env python3
"""
CodeAlpha - Task 1: Basic Network Sniffer
=========================================

A beginner-friendly packet sniffer built with Scapy.

It captures packets travelling through a network interface (or reads them
from a saved .pcap file), breaks each packet down layer by layer, and prints
the useful parts:

    * Ethernet layer  -> source / destination MAC addresses
    * Network layer   -> source / destination IP addresses (IPv4 / IPv6), TTL
    * Transport layer -> TCP / UDP ports, TCP flags, ICMP type
    * Application     -> DNS queries, HTTP requests, raw payload preview

At the end it prints a summary: how many packets of each protocol were seen
and which IP addresses talked the most.

Live capture needs administrator (root) rights, because reading every packet
on a network card is a privileged operation:

    sudo ./venv/bin/python sniffer.py -i wlp3s0 -c 20

Only sniff networks you own or have permission to monitor.
"""

import argparse
import os
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, IPv6, Raw,
        get_if_list, rdpcap, sniff, wrpcap,
    )
except ImportError:
    sys.exit("Scapy is not installed. Run:  pip install -r requirements.txt")


# --------------------------------------------------------------------------
# Small helpers for coloured terminal output (disabled with --no-color)
# --------------------------------------------------------------------------
class Color:
    HEADER = "\033[95m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    END = "\033[0m"

    @classmethod
    def disable(cls):
        for name in ("HEADER", "BLUE", "CYAN", "GREEN", "YELLOW", "RED", "BOLD", "END"):
            setattr(cls, name, "")


# Well-known port numbers -> the service that normally uses them.
# This lets us guess the application protocol (e.g. port 443 = HTTPS).
WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1900: "SSDP", 3306: "MySQL", 3389: "RDP",
    5353: "mDNS", 8080: "HTTP-ALT",
}

# The meaning of each letter in a TCP flags field.
TCP_FLAG_NAMES = {
    "S": "SYN", "A": "ACK", "F": "FIN", "R": "RST",
    "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR",
}

ICMP_TYPES = {
    0: "Echo Reply", 3: "Destination Unreachable", 5: "Redirect",
    8: "Echo Request", 11: "Time Exceeded",
}


class PacketSniffer:
    """Captures packets and prints a readable breakdown of each one."""

    def __init__(self, show_payload=True, payload_bytes=64, save_file=None):
        self.show_payload = show_payload
        self.payload_bytes = payload_bytes
        self.save_file = save_file

        self.packet_number = 0
        self.captured = []                 # kept only if we need to save a .pcap
        self.protocol_counter = Counter()  # e.g. {"TCP": 40, "UDP": 12}
        self.ip_counter = Counter()        # which IPs appear most often
        self.total_bytes = 0

    # ------------------------------------------------------------------
    # Analysis helpers
    # ------------------------------------------------------------------
    @staticmethod
    def service_name(sport, dport):
        """Guess the application protocol from the port numbers."""
        return WELL_KNOWN_PORTS.get(dport) or WELL_KNOWN_PORTS.get(sport) or ""

    @staticmethod
    def describe_tcp_flags(flags):
        """Turn Scapy's flag string (e.g. 'PA') into 'PSH, ACK'."""
        return ", ".join(TCP_FLAG_NAMES.get(f, f) for f in str(flags))

    def format_payload(self, data):
        """Show the payload both as readable text and as hex bytes."""
        chunk = data[: self.payload_bytes]
        # Printable ASCII characters are shown as-is, anything else as '.'
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_view = " ".join(f"{b:02x}" for b in chunk)
        more = f" ... (+{len(data) - len(chunk)} bytes)" if len(data) > len(chunk) else ""
        return text, hex_view, more

    # ------------------------------------------------------------------
    # Main per-packet callback (Scapy calls this for every packet)
    # ------------------------------------------------------------------
    def process_packet(self, packet):
        self.packet_number += 1
        self.total_bytes += len(packet)
        if self.save_file:
            self.captured.append(packet)

        C = Color
        timestamp = datetime.fromtimestamp(float(packet.time)).strftime("%H:%M:%S.%f")[:-3]
        lines = []
        protocol = "OTHER"

        # ---------- Layer 2: Ethernet ----------
        if packet.haslayer(Ether):
            eth = packet[Ether]
            lines.append(f"  {C.BLUE}[Ethernet]{C.END} {eth.src}  ->  {eth.dst}")

        # ---------- ARP (who has this IP?) ----------
        if packet.haslayer(ARP):
            arp = packet[ARP]
            protocol = "ARP"
            op = "Request (who-has)" if arp.op == 1 else "Reply (is-at)"
            lines.append(f"  {C.YELLOW}[ARP]{C.END} {op}: {arp.psrc} ({arp.hwsrc}) asks/tells about {arp.pdst}")

        # ---------- Layer 3: IP ----------
        ip_layer = None
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            protocol = "IPv4"
            lines.append(
                f"  {C.GREEN}[IPv4]{C.END} {C.BOLD}{ip_layer.src}{C.END}  ->  "
                f"{C.BOLD}{ip_layer.dst}{C.END}   TTL={ip_layer.ttl}  Length={ip_layer.len}"
            )
        elif packet.haslayer(IPv6):
            ip_layer = packet[IPv6]
            protocol = "IPv6"
            lines.append(
                f"  {C.GREEN}[IPv6]{C.END} {C.BOLD}{ip_layer.src}{C.END}  ->  "
                f"{C.BOLD}{ip_layer.dst}{C.END}   HopLimit={ip_layer.hlim}"
            )

        if ip_layer is not None:
            self.ip_counter[ip_layer.src] += 1
            self.ip_counter[ip_layer.dst] += 1

        # ---------- Layer 4: TCP / UDP / ICMP ----------
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            protocol = "TCP"
            service = self.service_name(tcp.sport, tcp.dport)
            lines.append(
                f"  {C.CYAN}[TCP]{C.END} Port {tcp.sport} -> {tcp.dport}"
                f"{'  (' + service + ')' if service else ''}"
                f"   Flags=[{self.describe_tcp_flags(tcp.flags)}]  Seq={tcp.seq}  Ack={tcp.ack}"
            )
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            protocol = "UDP"
            service = self.service_name(udp.sport, udp.dport)
            lines.append(
                f"  {C.CYAN}[UDP]{C.END} Port {udp.sport} -> {udp.dport}"
                f"{'  (' + service + ')' if service else ''}   Length={udp.len}"
            )
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            protocol = "ICMP"
            name = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
            lines.append(f"  {C.CYAN}[ICMP]{C.END} {name} (type={icmp.type}, code={icmp.code})")

        # ---------- Layer 7: a few application protocols ----------
        if packet.haslayer(DNS) and packet[DNS].qd is not None and packet.haslayer(DNSQR):
            dns = packet[DNS]
            query = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
            kind = "Response" if dns.qr else "Query"
            protocol = "DNS"
            lines.append(f"  {C.HEADER}[DNS]{C.END} {kind} for {C.BOLD}{query}{C.END}")

        if packet.haslayer(Raw):
            data = bytes(packet[Raw].load)
            # Plain-text HTTP requests start with a method name
            first_line = data.split(b"\r\n", 1)[0]
            if first_line.split(b" ")[0] in (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD") or first_line.startswith(b"HTTP/"):
                protocol = "HTTP"
                lines.append(f"  {C.HEADER}[HTTP]{C.END} {first_line.decode(errors='replace')}")

            if self.show_payload:
                text, hex_view, more = self.format_payload(data)
                lines.append(f"  {C.RED}[Payload]{C.END} {len(data)} bytes")
                lines.append(f"      ASCII : {text}{more}")
                lines.append(f"      HEX   : {hex_view}")

        self.protocol_counter[protocol] += 1

        header = (
            f"{C.BOLD}#{self.packet_number:<5}{C.END} {timestamp}  "
            f"{C.YELLOW}{protocol:<6}{C.END} {len(packet)} bytes"
        )
        print(header)
        print("\n".join(lines) if lines else f"  {packet.summary()}")
        print("-" * 78)

    # ------------------------------------------------------------------
    # Summary shown when capture ends
    # ------------------------------------------------------------------
    def print_summary(self):
        C = Color
        print(f"\n{C.BOLD}{'=' * 30} CAPTURE SUMMARY {'=' * 31}{C.END}")
        print(f"Total packets : {self.packet_number}")
        print(f"Total bytes   : {self.total_bytes}")

        if self.protocol_counter:
            print(f"\n{C.BOLD}Packets per protocol:{C.END}")
            for proto, count in self.protocol_counter.most_common():
                bar = "#" * max(1, int(40 * count / self.packet_number))
                print(f"  {proto:<6} {count:>5}  {bar}")

        if self.ip_counter:
            print(f"\n{C.BOLD}Most active IP addresses:{C.END}")
            for ip, count in self.ip_counter.most_common(5):
                print(f"  {ip:<40} {count} packets")

        if self.save_file and self.captured:
            wrpcap(self.save_file, self.captured)
            print(f"\nSaved {len(self.captured)} packets to {self.save_file} "
                  "(open it in Wireshark to explore further)")


def parse_args():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Basic Network Sniffer - capture and analyse network packets.",
        epilog="Examples:\n"
               "  sudo ./venv/bin/python sniffer.py -c 20\n"
               "  sudo ./venv/bin/python sniffer.py -i wlp3s0 -f 'tcp port 80'\n"
               "  sudo ./venv/bin/python sniffer.py -f 'udp port 53' -w dns.pcap\n"
               "  ./venv/bin/python sniffer.py -r dns.pcap",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-i", "--interface", help="network interface to sniff on (default: Scapy's default)")
    parser.add_argument("-c", "--count", type=int, default=0, help="number of packets to capture (0 = unlimited)")
    parser.add_argument("-t", "--timeout", type=int, help="stop after this many seconds")
    parser.add_argument("-f", "--filter", help="BPF filter, e.g. 'tcp', 'udp port 53', 'host 8.8.8.8'")
    parser.add_argument("-r", "--read", metavar="PCAP", help="analyse packets from a .pcap file instead of live capture")
    parser.add_argument("-w", "--write", metavar="PCAP", help="save captured packets to a .pcap file")
    parser.add_argument("--no-payload", action="store_true", help="do not print packet payloads")
    parser.add_argument("--payload-bytes", type=int, default=64, help="how many payload bytes to show (default 64)")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--list-interfaces", action="store_true", help="list available interfaces and exit")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.no_color or not sys.stdout.isatty():
        Color.disable()

    if args.list_interfaces:
        print("Available interfaces:")
        for name in get_if_list():
            print(f"  {name}")
        return

    sniffer = PacketSniffer(
        show_payload=not args.no_payload,
        payload_bytes=args.payload_bytes,
        save_file=args.write,
    )

    try:
        if args.read:
            # Offline mode: analyse an existing capture file (no root needed)
            print(f"Reading packets from {args.read} ...\n")
            packets = rdpcap(args.read)
            if args.count:
                packets = packets[: args.count]
            for pkt in packets:
                sniffer.process_packet(pkt)
        else:
            # Live mode: capturing from a network card requires root
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                sys.exit("Live capture needs root privileges. Try:\n"
                         "  sudo ./venv/bin/python sniffer.py")
            print(f"Sniffing on {args.interface or 'default interface'}"
                  f"{' with filter: ' + args.filter if args.filter else ''}"
                  " ... press Ctrl+C to stop.\n")
            sniff(
                iface=args.interface,
                filter=args.filter,
                prn=sniffer.process_packet,  # function called for each packet
                count=args.count,
                timeout=args.timeout,
                store=False,                 # we handle storage ourselves
            )
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
    except PermissionError:
        sys.exit("Permission denied: run with sudo.")
    except OSError as exc:
        sys.exit(f"Error: {exc}")

    sniffer.print_summary()


if __name__ == "__main__":
    main()
