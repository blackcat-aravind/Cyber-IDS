"""
packet_sniffer.py
=================
Real-Time Network Packet Sniffer using Scapy.

Cybersecurity Concept:
    Packet sniffing is the first step in any Network Intrusion Detection System (NIDS).
    By capturing raw packets off the wire, we can inspect traffic patterns, detect
    anomalies, and feed data into a detection engine.

    This module runs in a background thread so it does not block the dashboard or
    the IDS engine.  All captured packets are stored in a shared, thread-safe
    deque so other modules can consume them without copying.
"""

import threading
import time
import csv
import os
from datetime import datetime
from collections import deque

# ---------------------------------------------------------------------------
# Scapy import – kept inside a try/except so the module can be imported even
# when Scapy is not yet installed (useful for unit-testing stubs).
# ---------------------------------------------------------------------------
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[WARNING] Scapy is not installed. Run: pip install scapy")

# ---------------------------------------------------------------------------
# Shared packet buffer – thread-safe deque with a maximum length so memory
# usage stays bounded even on high-traffic networks.
# ---------------------------------------------------------------------------
MAX_PACKET_BUFFER = 10_000
packet_buffer: deque = deque(maxlen=MAX_PACKET_BUFFER)
packet_lock = threading.Lock()

# Path for persisting raw packet logs to disk
LOG_DIR = os.path.dirname(os.path.abspath(__file__))
PACKET_LOG_FILE = os.path.join(LOG_DIR, "logs.csv")

# Global flag to control the sniffer loop
_stop_event = threading.Event()


# ---------------------------------------------------------------------------
# Helper – extract structured info from a raw Scapy packet
# ---------------------------------------------------------------------------
def parse_packet(pkt) -> dict | None:
    """
    Parse a raw Scapy packet and return a structured dictionary.

    Cybersecurity Note:
        Extracting metadata (IPs, ports, protocol, size) from every packet is
        the foundation of traffic analysis.  We deliberately do NOT inspect
        payload/content to respect privacy; only headers are examined.

    Returns None if the packet does not contain an IP layer (e.g., ARP, 802.3).
    """
    if not pkt.haslayer(IP):
        return None

    ip_layer = pkt[IP]
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    size = len(pkt)
    protocol = "OTHER"
    src_port = 0
    dst_port = 0

    if pkt.haslayer(TCP):
        protocol = "TCP"
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "size": size,
    }


# ---------------------------------------------------------------------------
# Packet callback – called by Scapy for every captured packet
# ---------------------------------------------------------------------------
def _packet_callback(pkt):
    """
    Scapy callback: parse packet → store in shared buffer → append to CSV log.

    Cybersecurity Note:
        In a real SOC, packet callbacks feed a high-performance ring buffer.
        We mimic that here with a Python deque guarded by a threading.Lock.
    """
    record = parse_packet(pkt)
    if record is None:
        return

    with packet_lock:
        packet_buffer.append(record)

    # Persist to CSV (append mode) for offline analysis
    _append_to_csv(record)


# ---------------------------------------------------------------------------
# CSV persistence
# ---------------------------------------------------------------------------
_CSV_FIELDNAMES = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size"]
_csv_initialized = False


def _append_to_csv(record: dict):
    """Append a single packet record to the rotating CSV log."""
    global _csv_initialized
    write_header = not os.path.exists(PACKET_LOG_FILE) or not _csv_initialized
    with open(PACKET_LOG_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=_CSV_FIELDNAMES)
        if write_header:
            writer.writeheader()
            _csv_initialized = True
        writer.writerow(record)


# ---------------------------------------------------------------------------
# Sniffer thread
# ---------------------------------------------------------------------------
def _sniffer_worker(interface: str | None, packet_count: int, bpf_filter: str):
    """
    Background worker that runs Scapy's sniff() function.

    Args:
        interface   : Network interface name (None = auto-detect).
        packet_count: 0 means capture indefinitely.
        bpf_filter  : Berkeley Packet Filter string, e.g. "ip".
    """
    print(f"[Sniffer] Starting on interface: {interface or 'auto'} | filter: '{bpf_filter}'")
    try:
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=_packet_callback,
            count=packet_count,       # 0 = infinite
            store=False,              # don't store in Scapy; we handle storage
            stop_filter=lambda _: _stop_event.is_set(),
        )
    except Exception as exc:
        print(f"[Sniffer] Error: {exc}")
    finally:
        print("[Sniffer] Stopped.")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def start_sniffer(interface: str | None = None,
                  bpf_filter: str = "ip",
                  packet_count: int = 0) -> threading.Thread:
    """
    Start the packet sniffer in a daemon background thread.

    Args:
        interface   : NIC to listen on. None → Scapy auto-selects.
        bpf_filter  : BPF filter (default 'ip' captures all IP traffic).
        packet_count: Number of packets to capture (0 = unlimited).

    Returns:
        The running Thread object.

    Cybersecurity Note:
        On Windows, Scapy requires Npcap (https://npcap.com/) to be installed.
        On Linux/macOS run as root or with CAP_NET_RAW capability.
    """
    if not SCAPY_AVAILABLE:
        raise RuntimeError("Scapy is required. Install it with: pip install scapy")

    _stop_event.clear()
    thread = threading.Thread(
        target=_sniffer_worker,
        args=(interface, packet_count, bpf_filter),
        daemon=True,
        name="PacketSnifferThread",
    )
    thread.start()
    return thread


def stop_sniffer():
    """Signal the sniffer thread to stop after the next packet arrives."""
    _stop_event.set()
    print("[Sniffer] Stop signal sent.")


def get_packets(n: int = 100) -> list[dict]:
    """
    Return the most-recent *n* packets from the shared buffer.

    Args:
        n: Maximum number of packets to return.
    """
    with packet_lock:
        packets = list(packet_buffer)
    return packets[-n:]


def list_interfaces() -> list[str]:
    """Return available network interface names detected by Scapy."""
    if not SCAPY_AVAILABLE:
        return []
    return get_if_list()


# ---------------------------------------------------------------------------
# CLI entry-point – run this file directly for standalone testing
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    print("=" * 60)
    print("  Real-Time Packet Sniffer  (press Ctrl+C to stop)")
    print("=" * 60)
    print(f"Available interfaces: {list_interfaces()}")
    print()

    sniffer_thread = start_sniffer()

    try:
        while True:
            time.sleep(2)
            recent = get_packets(5)
            print(f"\n[Live Feed] Last {len(recent)} packets captured:")
            for p in recent:
                print(
                    f"  {p['timestamp']} | {p['protocol']:5s} | "
                    f"{p['src_ip']}:{p['src_port']} -> "
                    f"{p['dst_ip']}:{p['dst_port']} | {p['size']} bytes"
                )
    except KeyboardInterrupt:
        print("\n[Main] Stopping sniffer...")
        stop_sniffer()
        sniffer_thread.join(timeout=3)
        print("[Main] Done.")
