import argparse
import csv
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from rich.console import Console

console = Console()


def parse_packet(pkt, csv_writer=None):
    if not pkt.haslayer(IP):
        return

    timestamp = datetime.now().strftime("%H:%M:%S")
    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    protocol = "OTHER"
    ports = "-"
    payload_preview = ""

    if pkt.haslayer(TCP):
        protocol = "TCP"
        ports = f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        ports = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"
        ports = f"type={pkt[ICMP].type}"

    if pkt.haslayer(Raw):
        raw_bytes = bytes(pkt[Raw].load)[:40]
        payload_preview = "".join(
            chr(b) if 32 <= b <= 126 else "." for b in raw_bytes
        )

    console.print(
        f"[cyan]{timestamp}[/cyan] | [bold]{protocol:<5}[/bold] | "
        f"{src_ip:<15} -> {dst_ip:<15} | {ports:<15} | {payload_preview}"
    )

    if csv_writer:
        csv_writer.writerow(
            [timestamp, protocol, src_ip, dst_ip, ports, payload_preview]
        )


def main():
    parser = argparse.ArgumentParser(
        description="Simple Network Packet Analyzer (Scapy)"
    )
    parser.add_argument(
        "-i", "--interface", help="Network interface (e.g., wlan0, eth0, lo)"
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited)",
    )
    parser.add_argument(
        "-f",
        "--filter",
        default="",
        help="BPF filter (e.g., 'tcp', 'udp', 'icmp', 'port 80')",
    )
    parser.add_argument(
        "-o", "--output", help="Save captured packets to a CSV file"
    )
    args = parser.parse_args()

    console.print(
        "[bold green]Starting packet capture...[/bold green] (Press Ctrl+C to stop)"
    )
    console.print(
        "[dim]Time     | Proto | Source IP       -> Destination IP  | Ports           | Payload Preview[/dim]"
    )

    csv_file = None
    csv_writer = None
    if args.output:
        csv_file = open(args.output, "w", newline="", encoding="utf-8")
        csv_writer = csv.writer(csv_file)
        csv_writer.writerow(
            ["Timestamp", "Protocol", "Source IP", "Destination IP", "Ports", "Payload Preview"]
        )

    try:
        sniff(
            iface=args.interface,
            filter=args.filter or None,
            count=args.count,
            prn=lambda pkt: parse_packet(pkt, csv_writer),
            store=False,
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Capture stopped by user.[/yellow]")
    finally:
        if csv_file:
            csv_file.close()
            console.print(f"[green]Saved logs to {args.output}[/green]")


if __name__ == "__main__":
    main()
