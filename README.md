# CodeAlpha – Basic Network Sniffer (Task 1)

A Python packet sniffer built with [Scapy](https://scapy.net/) as part of the CodeAlpha Cyber Security internship.
It captures network packets live (or reads a saved `.pcap` file), breaks each packet down layer by layer, and shows:

- **Ethernet**: source and destination MAC addresses
- **IP (v4/v6)**: source and destination IP addresses, TTL, length
- **Transport**: TCP/UDP ports with a guess at the service (HTTP, DNS, HTTPS…), TCP flags (SYN, ACK, FIN…), ICMP type
- **Application**: DNS queries/responses, plain-text HTTP requests
- **Payload**: the first bytes of data, shown as ASCII and hex
- **Summary**: packets per protocol and the most active IP addresses

## Setup

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## Usage

Live capture needs root, because reading raw packets from a network card is a privileged operation.

```bash
# list network interfaces
./venv/bin/python sniffer.py --list-interfaces

# capture 20 packets on the default interface
sudo ./venv/bin/python sniffer.py -c 20

# capture only web traffic on Wi-Fi for 30 seconds
sudo ./venv/bin/python sniffer.py -i wlp3s0 -f "tcp port 80 or tcp port 443" -t 30

# capture DNS lookups and save them for Wireshark
sudo ./venv/bin/python sniffer.py -f "udp port 53" -w dns.pcap

# analyse a saved capture (no root needed)
./venv/bin/python sniffer.py -r samples/sample_traffic.pcap
```

| Option | Meaning |
|---|---|
| `-i`, `--interface` | interface to sniff on (e.g. `wlp3s0`, `eth0`) |
| `-c`, `--count` | stop after N packets (0 = unlimited, Ctrl+C to stop) |
| `-t`, `--timeout` | stop after N seconds |
| `-f`, `--filter` | BPF filter such as `tcp`, `udp port 53`, `host 8.8.8.8` |
| `-r`, `--read` | read packets from a `.pcap` file |
| `-w`, `--write` | save captured packets to a `.pcap` file |
| `--no-payload` | hide payload bytes |
| `--payload-bytes` | how many payload bytes to show (default 64) |
| `--no-color` | plain output |

## Example output

```
#6     21:45:01.250  HTTP   109 bytes
  [Ethernet] aa:bb:cc:00:00:01  ->  aa:bb:cc:00:00:02
  [IPv4] 192.168.1.10  ->  93.184.216.34   TTL=64  Length=95
  [TCP] Port 40000 -> 80  (HTTP)   Flags=[PSH, ACK]  Seq=1001  Ack=5001
  [HTTP] GET / HTTP/1.1
  [Payload] 55 bytes
      ASCII : GET / HTTP/1.1..Host: example.com..User-Agent: demo....
      HEX   : 47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a ...
```

## How it works

1. `scapy.sniff()` asks the operating system for a copy of every packet passing through the network interface.
2. For each packet, Scapy calls `process_packet()`, which checks which layers are present (`Ether`, `IP`, `TCP`, `UDP`, `ICMP`, `DNS`, `Raw`…) and prints the important fields of each.
3. Counters track protocols and IP addresses, and a summary is printed when the capture ends.

## Ethics

Only sniff networks you own or have explicit permission to monitor. Capturing other people's traffic without consent is illegal in many countries.
