"""
attack_simulator.py
===================
Attack Simulation Script for Demonstration Purposes.

Cybersecurity Concept:
    Red teams and security researchers use controlled attack simulations (also
    called "penetration testing" or "exploit proof-of-concepts") to verify that
    defensive tools like an IDS actually detect malicious behaviour.

    This script injects synthetic packet records directly into the intrusion
    detector rather than sending real network packets, making it safe to run
    in any environment without requiring elevated privileges or actual network
    access.

Simulated Attacks:
    1. Port Scan        – Rapid sweep of many destination ports from one IP.
    2. Packet Flood     – High-rate packet burst simulating a DDoS flood.
    3. Brute Force SSH  – Repeated TCP connections to port 22 (SSH).

Usage::
    python attack_simulator.py              # run all simulations
    python attack_simulator.py --scan       # port scan only
    python attack_simulator.py --flood      # packet flood only
    python attack_simulator.py --brute      # SSH brute force only
"""

import argparse
import random
import time
from datetime import datetime

# ---------------------------------------------------------------------------
# We feed synthetic packets directly into the IDS engine via ingest_packet().
# ---------------------------------------------------------------------------
from intrusion_detector import ingest_packet, get_alerts

# ---------------------------------------------------------------------------
# Known real-world "attacker" IPs used in the simulation (public IPs only;
# these are chosen from IANA documentation / reserved example ranges so they
# are safe to display without real-world attribution).
# ---------------------------------------------------------------------------
ATTACKER_IPS = [
    "203.0.113.42",   # TEST-NET-3 (RFC 5737 documentation range)
    "198.51.100.7",   # TEST-NET-2 (RFC 5737 documentation range)
    "192.0.2.100",    # TEST-NET-1 (RFC 5737 documentation range)
    "185.220.101.34", # Simulated Tor exit node
    "91.108.4.10",    # Simulated Russian IP block
    "103.21.244.0",   # Simulated Asian IP block
    "45.33.32.156",   # nmap.scanme.org (public test target)
]

TARGET_IP = "10.0.0.1"   # Internal server to be "attacked"
PROTOCOLS = ["TCP", "UDP"]


def _make_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                 protocol: str = "TCP", size: int = 64) -> dict:
    """Build a minimal synthetic packet dictionary."""
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip":    src_ip,
        "dst_ip":    dst_ip,
        "src_port":  src_port,
        "dst_port":  dst_port,
        "protocol":  protocol,
        "size":      size,
    }


# ---------------------------------------------------------------------------
# Simulation 1 – Port Scan
# ---------------------------------------------------------------------------
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 8888,
]


def simulate_port_scan(attacker_ip: str = "203.0.113.42",
                       target_ip: str = TARGET_IP,
                       port_count: int = 20,
                       delay: float = 0.1) -> None:
    """
    Simulate a TCP port scan (e.g., Nmap SYN scan).

    Cybersecurity Note:
        An attacker probes each port to see which ones respond.  The IDS
        should detect this as ≥ 10 unique ports contacted within 5 seconds.

    Args:
        attacker_ip : Source IP conducting the scan.
        target_ip   : Destination IP being scanned.
        port_count  : Number of ports to probe.
        delay       : Seconds between each probe packet.
    """
    print(f"\n[Simulator] Starting PORT SCAN: {attacker_ip} → {target_ip}")
    print(f"            Probing {port_count} ports with {delay:.2f}s delay …")
    ports = random.sample(COMMON_PORTS * 3, min(port_count, len(COMMON_PORTS * 3)))
    for i, port in enumerate(ports):
        pkt = _make_packet(
            src_ip=attacker_ip,
            dst_ip=target_ip,
            src_port=random.randint(40000, 65535),
            dst_port=port,
            protocol="TCP",
            size=random.randint(40, 80),
        )
        ingest_packet(pkt)
        print(f"  [Probe {i+1:>3}] {attacker_ip} → {target_ip}:{port} (TCP)")
        time.sleep(delay)
    print(f"[Simulator] Port scan complete. Sent {port_count} probe packets.")


# ---------------------------------------------------------------------------
# Simulation 2 – High-traffic / DDoS Flood
# ---------------------------------------------------------------------------
def simulate_packet_flood(attacker_ip: str = "198.51.100.7",
                          target_ip: str = TARGET_IP,
                          target_port: int = 80,
                          packet_count: int = 200,
                          delay: float = 0.02) -> None:
    """
    Simulate a high-rate packet flood (UDP/TCP flood DoS attack).

    Cybersecurity Note:
        DoS floods aim to exhaust the target's bandwidth or connection table.
        UDP floods are amplified reflector attacks; TCP SYN floods exploit the
        three-way handshake to leave half-open connections.

    Args:
        attacker_ip  : Source IP of the attacker.
        target_ip    : Destination IP being flooded.
        target_port  : Destination port (80 = HTTP).
        packet_count : Total packets to send in the burst.
        delay        : Delay between packets (lower → faster flood).
    """
    print(f"\n[Simulator] Starting PACKET FLOOD: {attacker_ip} → {target_ip}:{target_port}")
    print(f"            Sending {packet_count} packets at ~{1/delay:.0f} pps …")
    protocol = random.choice(["UDP", "TCP"])
    for i in range(packet_count):
        pkt = _make_packet(
            src_ip=attacker_ip,
            dst_ip=target_ip,
            src_port=random.randint(1024, 65535),
            dst_port=target_port,
            protocol=protocol,
            size=random.randint(512, 1500),
        )
        ingest_packet(pkt)
        if (i + 1) % 50 == 0:
            print(f"  [Flood] Sent {i+1} packets so far …")
        time.sleep(delay)
    print(f"[Simulator] Flood complete. Sent {packet_count} packets.")


# ---------------------------------------------------------------------------
# Simulation 3 – SSH Brute Force
# ---------------------------------------------------------------------------
def simulate_brute_force(attacker_ip: str = "192.0.2.100",
                         target_ip: str = TARGET_IP,
                         attempt_count: int = 30,
                         delay: float = 0.2) -> None:
    """
    Simulate repeated SSH login attempts (brute-force / credential stuffing).

    Cybersecurity Note:
        SSH brute force is one of the most common attack patterns seen in the
        wild.  Tools like Hydra or Medusa iterate through password lists.
        Each TCP connection to port 22 from the same source within a short
        window is the key signal.

    Args:
        attacker_ip   : Source IP making the attempts.
        target_ip     : Target SSH server.
        attempt_count : Number of simulated login attempts.
        delay         : Seconds between each attempt.
    """
    print(f"\n[Simulator] Starting SSH BRUTE FORCE: {attacker_ip} → {target_ip}:22")
    print(f"            Simulating {attempt_count} login attempts …")
    for i in range(attempt_count):
        pkt = _make_packet(
            src_ip=attacker_ip,
            dst_ip=target_ip,
            src_port=random.randint(40000, 65535),
            dst_port=22,
            protocol="TCP",
            size=random.randint(60, 120),
        )
        ingest_packet(pkt)
        if (i + 1) % 10 == 0:
            print(f"  [Brute] {i+1} attempts sent …")
        time.sleep(delay)
    print(f"[Simulator] Brute force simulation complete. Sent {attempt_count} packets.")


# ---------------------------------------------------------------------------
# Combined demonstration
# ---------------------------------------------------------------------------
def run_full_demo():
    """Run all three attack simulations sequentially with a pause between each."""
    print("=" * 60)
    print("  Cyber Attack Simulator – Full Demo")
    print("=" * 60)

    attacker = random.choice(ATTACKER_IPS)
    simulate_port_scan(attacker_ip=attacker, port_count=15, delay=0.05)
    time.sleep(2)

    attacker2 = random.choice(ATTACKER_IPS)
    simulate_packet_flood(attacker_ip=attacker2, packet_count=150, delay=0.02)
    time.sleep(2)

    attacker3 = random.choice(ATTACKER_IPS)
    simulate_brute_force(attacker_ip=attacker3, attempt_count=25, delay=0.1)

    print("\n" + "=" * 60)
    print(f"  Demo Complete. Total alerts generated: {len(get_alerts())}")
    print("=" * 60)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Cyber Attack Simulator for IDS demonstration"
    )
    parser.add_argument("--scan",  action="store_true", help="Simulate port scan only")
    parser.add_argument("--flood", action="store_true", help="Simulate packet flood only")
    parser.add_argument("--brute", action="store_true", help="Simulate SSH brute force only")
    args = parser.parse_args()

    if args.scan:
        simulate_port_scan()
    elif args.flood:
        simulate_packet_flood()
    elif args.brute:
        simulate_brute_force()
    else:
        run_full_demo()
