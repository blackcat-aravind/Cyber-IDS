"""
intrusion_detector.py
=====================
Rule-Based Intrusion Detection Engine (IDS).

Cybersecurity Concept:
    A Signature/Rule-Based IDS examines captured network traffic against a set
    of predefined rules (signatures) and fires an alert when a rule is matched.
    This is the same approach used by open-source NIDSes like Snort and Suricata,
    though those tools operate at wire speed using compiled C rules.

    Our engine runs in a lightweight Python thread and inspects the shared packet
    buffer produced by packet_sniffer.py.

Detection Rules Implemented:
    1. Port Scan Detection  – ≥ N unique destination ports contacted by the same
       source IP within T seconds triggers a PORT_SCAN alert.
    2. High Traffic / Flood – total packet rate from a single source IP exceeds
       a per-second threshold (DDoS / flooding attack indicator).
    3. Repeated Connection  – same {src_ip, dst_ip, dst_port} tuple seen more
       than a configurable number of times within a short window (brute-force /
       credential stuffing indicator).
"""

import threading
import time
import csv
import os
from collections import defaultdict, deque
from datetime import datetime

# ---------------------------------------------------------------------------
# Configuration – tweak these thresholds to tune sensitivity
# ---------------------------------------------------------------------------
PORT_SCAN_PORT_THRESHOLD = 10        # unique ports within the time window
PORT_SCAN_TIME_WINDOW_SEC = 5        # seconds

HIGH_TRAFFIC_PPS_THRESHOLD = 100     # packets per second from a single source
HIGH_TRAFFIC_TIME_WINDOW_SEC = 5     # rolling window in seconds

REPEAT_CONN_THRESHOLD = 20           # same src→dst:port hits within window
REPEAT_CONN_TIME_WINDOW_SEC = 10     # seconds

# ---------------------------------------------------------------------------
# Shared alert buffer – thread-safe; consumed by dashboard and alert_manager
# ---------------------------------------------------------------------------
MAX_ALERT_BUFFER = 5_000
alert_buffer: deque = deque(maxlen=MAX_ALERT_BUFFER)
alert_lock = threading.Lock()

# Path for persisting alerts to disk
LOG_DIR = os.path.dirname(os.path.abspath(__file__))
ALERT_LOG_FILE = os.path.join(LOG_DIR, "attack_log.csv")

_stop_event = threading.Event()

# ---------------------------------------------------------------------------
# Per-IP state tracking  (in-memory; cleared periodically)
# ---------------------------------------------------------------------------
# {src_ip: deque of (timestamp_float, dst_port)}
_port_scan_tracker: dict[str, deque] = defaultdict(lambda: deque())

# {src_ip: deque of timestamp_float}
_traffic_tracker: dict[str, deque] = defaultdict(lambda: deque())

# {(src_ip, dst_ip, dst_port): deque of timestamp_float}
_repeat_conn_tracker: dict[tuple, deque] = defaultdict(lambda: deque())

_state_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Alert helpers
# ---------------------------------------------------------------------------
SEVERITY_LEVELS = {
    "PORT_SCAN": "High",
    "HIGH_TRAFFIC": "Medium",
    "REPEAT_CONNECTION": "Medium",
}


def _build_alert(attack_type: str,
                 src_ip: str,
                 dst_ip: str = "N/A",
                 port: int | str = "N/A",
                 protocol: str = "N/A",
                 extra: dict | None = None) -> dict:
    """Construct a standardized alert dictionary."""
    alert = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "attack_type": attack_type,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "port": port,
        "protocol": protocol,
        "severity": SEVERITY_LEVELS.get(attack_type, "Low"),
    }
    if extra:
        alert.update(extra)
    return alert


def _fire_alert(alert: dict):
    """
    Push a new alert into the shared buffer and persist it to CSV.

    Cybersecurity Note:
        In production NIDSes, alerts are streamed to a SIEM (Security Information
        and Event Management) system like Splunk or Elastic Security.  Here we use
        a simple CSV file as a portable substitute.
    """
    with alert_lock:
        alert_buffer.append(alert)

    _append_alert_to_csv(alert)

    # Pretty-print to stdout for immediate visibility
    print(
        f"\n🚨 [ALERT] {alert['attack_type']} | "
        f"Src: {alert['src_ip']} | "
        f"Dst: {alert['dst_ip']}:{alert['port']} | "
        f"Severity: {alert['severity']} | "
        f"Time: {alert['timestamp']}"
    )


# ---------------------------------------------------------------------------
# CSV persistence for alerts
# ---------------------------------------------------------------------------
_ALERT_CSV_FIELDS = [
    "timestamp", "attack_type", "src_ip", "dst_ip",
    "port", "protocol", "severity",
]
_alert_csv_initialized = False


def _append_alert_to_csv(alert: dict):
    """Append a single alert record to the attack log CSV."""
    global _alert_csv_initialized
    write_header = not os.path.exists(ALERT_LOG_FILE) or not _alert_csv_initialized
    with open(ALERT_LOG_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=_ALERT_CSV_FIELDS, extrasaction="ignore")
        if write_header:
            writer.writeheader()
            _alert_csv_initialized = True
        writer.writerow(alert)


# ---------------------------------------------------------------------------
# Rule evaluation functions
# ---------------------------------------------------------------------------
def _check_port_scan(packet: dict, now: float):
    """
    Rule 1 – Port Scan Detection.

    A port scan occurs when an attacker probes many ports on a target to
    discover which services are running.  Tools like Nmap are commonly used
    for this.  We detect it by counting distinct destination ports seen from
    the same source IP within a rolling time window.
    """
    src_ip = packet["src_ip"]
    dst_port = packet["dst_port"]

    with _state_lock:
        tracker = _port_scan_tracker[src_ip]
        # Expire old entries outside the time window
        while tracker and (now - tracker[0][0]) > PORT_SCAN_TIME_WINDOW_SEC:
            tracker.popleft()
        tracker.append((now, dst_port))

        unique_ports = {entry[1] for entry in tracker}
        if len(unique_ports) >= PORT_SCAN_PORT_THRESHOLD:
            # Clear state so we don't fire the same alert continuously
            _port_scan_tracker[src_ip] = deque()

    if len(unique_ports) >= PORT_SCAN_PORT_THRESHOLD:
        alert = _build_alert(
            attack_type="PORT_SCAN",
            src_ip=src_ip,
            dst_ip=packet["dst_ip"],
            port=",".join(str(p) for p in sorted(unique_ports)),
            protocol=packet["protocol"],
            extra={"unique_ports": len(unique_ports)},
        )
        _fire_alert(alert)


def _check_high_traffic(packet: dict, now: float):
    """
    Rule 2 – High Traffic / Packet Flood Detection.

    A very high packet rate from one source IP can indicate a DoS (Denial of
    Service) flood attack, ping-of-death, or SYN flood.  We measure the packet
    rate within a rolling window.
    """
    src_ip = packet["src_ip"]

    with _state_lock:
        tracker = _traffic_tracker[src_ip]
        # Expire old timestamps outside the window
        while tracker and (now - tracker[0]) > HIGH_TRAFFIC_TIME_WINDOW_SEC:
            tracker.popleft()
        tracker.append(now)
        count = len(tracker)
        # Compute effective PPS over window
        pps = count / HIGH_TRAFFIC_TIME_WINDOW_SEC
        triggered = pps >= HIGH_TRAFFIC_PPS_THRESHOLD
        if triggered:
            _traffic_tracker[src_ip] = deque()

    if triggered:
        alert = _build_alert(
            attack_type="HIGH_TRAFFIC",
            src_ip=src_ip,
            dst_ip=packet["dst_ip"],
            port=packet["dst_port"],
            protocol=packet["protocol"],
            extra={"pps": round(pps, 1)},
        )
        _fire_alert(alert)


def _check_repeat_connection(packet: dict, now: float):
    """
    Rule 3 – Repeated Connection Detection.

    Repeatedly hitting the same destination IP:Port from the same source is a
    pattern often associated with brute-force login attacks (e.g., SSH/RDP
    password guessing) or connection-state exhaustion attacks.
    """
    key = (packet["src_ip"], packet["dst_ip"], packet["dst_port"])

    with _state_lock:
        tracker = _repeat_conn_tracker[key]
        while tracker and (now - tracker[0]) > REPEAT_CONN_TIME_WINDOW_SEC:
            tracker.popleft()
        tracker.append(now)
        count = len(tracker)
        triggered = count >= REPEAT_CONN_THRESHOLD
        if triggered:
            _repeat_conn_tracker[key] = deque()

    if triggered:
        alert = _build_alert(
            attack_type="REPEAT_CONNECTION",
            src_ip=key[0],
            dst_ip=key[1],
            port=key[2],
            protocol=packet["protocol"],
            extra={"repeat_count": count},
        )
        _fire_alert(alert)


# ---------------------------------------------------------------------------
# Main detection loop
# ---------------------------------------------------------------------------
def _detection_worker(get_packets_fn, poll_interval: float = 0.5):
    """
    Background worker: continuously pulls packets from the sniffer buffer and
    runs every detection rule against each new packet.

    Args:
        get_packets_fn : Callable that returns a list of recent packet dicts.
        poll_interval  : Seconds between polling cycles.
    """
    print("[IDS] Intrusion Detection Engine started.")
    last_seen_count = 0

    while not _stop_event.is_set():
        packets = get_packets_fn(MAX_ALERT_BUFFER)  # get all recent packets
        new_packets = packets[last_seen_count:]
        last_seen_count = len(packets)

        now = time.time()
        for pkt in new_packets:
            _check_port_scan(pkt, now)
            _check_high_traffic(pkt, now)
            _check_repeat_connection(pkt, now)

        time.sleep(poll_interval)

    print("[IDS] Intrusion Detection Engine stopped.")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def start_ids(get_packets_fn, poll_interval: float = 0.5) -> threading.Thread:
    """
    Start the IDS detection engine in a daemon background thread.

    Args:
        get_packets_fn  : Reference to packet_sniffer.get_packets (or a stub).
        poll_interval   : How often (seconds) to poll for new packets.

    Returns:
        The running Thread object.
    """
    _stop_event.clear()
    thread = threading.Thread(
        target=_detection_worker,
        args=(get_packets_fn, poll_interval),
        daemon=True,
        name="IDSDetectionThread",
    )
    thread.start()
    return thread


def stop_ids():
    """Signal the IDS thread to stop."""
    _stop_event.set()


def get_alerts(n: int = 200) -> list[dict]:
    """Return the most-recent *n* alerts from the shared buffer."""
    with alert_lock:
        alerts = list(alert_buffer)
    return alerts[-n:]


def ingest_packet(packet: dict):
    """
    Directly feed a single packet dict into the detection rules.
    Useful for the attack simulator and unit tests.
    """
    now = time.time()
    _check_port_scan(packet, now)
    _check_high_traffic(packet, now)
    _check_repeat_connection(packet, now)


# ---------------------------------------------------------------------------
# CLI entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(__file__))
    from packet_sniffer import start_sniffer, get_packets

    print("=" * 60)
    print("  Intrusion Detection Engine  (press Ctrl+C to stop)")
    print("=" * 60)

    start_sniffer()
    ids_thread = start_ids(get_packets)

    try:
        while True:
            time.sleep(5)
            alerts = get_alerts(10)
            print(f"\n[IDS Status] Total alerts in buffer: {len(get_alerts())}")
            for a in alerts[-5:]:
                print(f"  {a['timestamp']} | {a['attack_type']} | {a['src_ip']} -> "
                      f"{a['dst_ip']}:{a['port']} | {a['severity']}")
    except KeyboardInterrupt:
        stop_ids()
        ids_thread.join(timeout=3)
        print("\n[Main] IDS stopped.")
