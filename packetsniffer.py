import argparse
from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap
from datetime import datetime

parser = argparse.ArgumentParser(description="Simple Network Packet Sniffer using Scapy")
parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = unlimited)")
parser.add_argument("--filter", type=str, default="", help="BPF filter (e.g., 'tcp', 'udp', 'icmp')")
parser.add_argument("--log", type=str, help="Path to save packet log (optional)")
parser.add_argument("--pcap", type=str, help="Path to save packets as .pcap file (optional)")
args = parser.parse_args()

captured_packets = []

def process_packet(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        timestamp = datetime.fromtimestamp(packet.time).strftime('%Y-%m-%d %H:%M:%S')
        size = len(packet)

        output = f"[{timestamp}] IP Packet: {src_ip} -> {dst_ip} | Protocol: {proto} | Size: {size} bytes"

        if TCP in packet:
            output += f" | TCP Ports: {packet[TCP].sport} -> {packet[TCP].dport}"
        elif UDP in packet:
            output += f" | UDP Ports: {packet[UDP].sport} -> {packet[UDP].dport}"
        elif ICMP in packet:
            output += " | ICMP Packet"

        print(output)

        if args.log:
            with open(args.log, "a") as f:
                f.write(output + "\n")

        if args.pcap:
            captured_packets.append(packet)

print("[*] Starting packet sniffer... Press CTRL+C to stop.")
sniff(prn=process_packet, store=0, count=args.count, filter=args.filter)

if args.pcap:
    wrpcap(args.pcap, captured_packets)
    print(f"[+] Saved captured packets to {args.pcap}")
