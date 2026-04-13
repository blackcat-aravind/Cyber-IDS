"""
alert_manager.py
================
Alert Management and Display Module.

Cybersecurity Concept:
    In a Security Operations Center (SOC), alerts are classified, de-duplicated,
    and presented to analysts via a SIEM.  This module formats raw alert
    dictionaries into human-readable output and provides helper utilities
    consumed by the Streamlit dashboard.

Features:
    - Rich console display with severity colour hints (ANSI codes).
    - Alert filtering and search by IP / attack type.
    - Alert statistics (summary counts by type and severity).
    - De-duplication window to suppress repeat alerts within a cooldown.
"""

import time
from collections import defaultdict, deque
from datetime import datetime

# ---------------------------------------------------------------------------
# ANSI colour helpers (terminal output only; not used in Streamlit)
# ---------------------------------------------------------------------------
RESET  = "\033[0m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
BOLD   = "\033[1m"

SEVERITY_COLORS = {
    "High":     RED,
    "Medium":   YELLOW,
    "Low":      GREEN,
    "Critical": RED + BOLD,
}

# ---------------------------------------------------------------------------
# De-duplication – suppress the same alert type from the same IP for N seconds
# to prevent console spam during persistent attacks.
# ---------------------------------------------------------------------------
_DEDUP_COOLDOWN_SEC = 30  # seconds between identical alerts

# {(src_ip, attack_type): last_alert_epoch}
_dedup_cache: dict[tuple, float] = {}


def _is_duplicate(alert: dict) -> bool:
    """Return True if an identical alert was fired within the cooldown window."""
    key = (alert.get("src_ip", ""), alert.get("attack_type", ""))
    last = _dedup_cache.get(key, 0)
    now = time.time()
    if now - last < _DEDUP_COOLDOWN_SEC:
        return True
    _dedup_cache[key] = now
    return False


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
ALERT_BANNER = """
╔══════════════════════════════════════════════════════════╗
║                 ⚠  SECURITY ALERT DETECTED  ⚠           ║
╚══════════════════════════════════════════════════════════╝"""

ALERT_TEMPLATES = {
    "PORT_SCAN": (
        "ALERT: PORT SCAN DETECTED\n"
        "  Source IP   : {src_ip}\n"
        "  Target IP   : {dst_ip}\n"
        "  Target Ports: {port}\n"
        "  Severity    : {severity}\n"
        "  Protocol    : {protocol}\n"
        "  Time        : {timestamp}"
    ),
    "HIGH_TRAFFIC": (
        "ALERT: HIGH TRAFFIC / FLOOD DETECTED\n"
        "  Source IP   : {src_ip}\n"
        "  Target IP   : {dst_ip}\n"
        "  Target Port : {port}\n"
        "  Severity    : {severity}\n"
        "  Protocol    : {protocol}\n"
        "  Time        : {timestamp}"
    ),
    "REPEAT_CONNECTION": (
        "ALERT: REPEATED CONNECTION DETECTED\n"
        "  Source IP   : {src_ip}\n"
        "  Target IP   : {dst_ip}\n"
        "  Target Port : {port}\n"
        "  Severity    : {severity}\n"
        "  Protocol    : {protocol}\n"
        "  Time        : {timestamp}"
    ),
}

DEFAULT_TEMPLATE = (
    "ALERT: {attack_type}\n"
    "  Source IP   : {src_ip}\n"
    "  Target IP   : {dst_ip}\n"
    "  Port        : {port}\n"
    "  Severity    : {severity}\n"
    "  Time        : {timestamp}"
)


def format_alert(alert: dict) -> str:
    """
    Return a human-readable string representation of an alert.

    Args:
        alert: Alert dictionary produced by intrusion_detector._build_alert().

    Returns:
        Formatted multi-line string.
    """
    template = ALERT_TEMPLATES.get(alert.get("attack_type", ""), DEFAULT_TEMPLATE)
    try:
        return template.format(**alert)
    except KeyError:
        return str(alert)


def display_alert(alert: dict, suppress_duplicates: bool = True):
    """
    Print a formatted alert to stdout with ANSI colour codes.

    Args:
        alert              : Alert dictionary.
        suppress_duplicates: If True, skip alerts identical to a recent one.
    """
    if suppress_duplicates and _is_duplicate(alert):
        return

    severity  = alert.get("severity", "Low")
    color     = SEVERITY_COLORS.get(severity, CYAN)
    body      = format_alert(alert)

    print(color + ALERT_BANNER + RESET)
    print(color + body + RESET)
    print()


# ---------------------------------------------------------------------------
# Statistics and filtering utilities  (consumed by the dashboard)
# ---------------------------------------------------------------------------

def count_by_attack_type(alerts: list[dict]) -> dict[str, int]:
    """Return a {attack_type: count} mapping for the given alert list."""
    counts: dict[str, int] = defaultdict(int)
    for a in alerts:
        counts[a.get("attack_type", "UNKNOWN")] += 1
    return dict(counts)


def count_by_severity(alerts: list[dict]) -> dict[str, int]:
    """Return a {severity: count} mapping."""
    counts: dict[str, int] = defaultdict(int)
    for a in alerts:
        counts[a.get("severity", "Unknown")] += 1
    return dict(counts)


def top_attacker_ips(alerts: list[dict], top_n: int = 10) -> list[tuple[str, int]]:
    """
    Return the top *top_n* attacker IPs sorted by number of alerts triggered.

    Returns: List of (ip_address, alert_count) tuples, descending by count.
    """
    counts: dict[str, int] = defaultdict(int)
    for a in alerts:
        ip = a.get("src_ip", "0.0.0.0")
        counts[ip] += 1
    return sorted(counts.items(), key=lambda x: x[1], reverse=True)[:top_n]


def filter_alerts(alerts: list[dict],
                  attack_type: str | None = None,
                  severity: str | None = None,
                  src_ip: str | None = None) -> list[dict]:
    """
    Filter alerts by one or more criteria.

    Args:
        alerts      : Full list of alert dicts.
        attack_type : If provided, keep only alerts of this type.
        severity    : If provided, keep only alerts of this severity.
        src_ip      : If provided, keep only alerts from this source IP.

    Returns:
        Filtered list of alert dicts.
    """
    result = alerts
    if attack_type:
        result = [a for a in result if a.get("attack_type") == attack_type]
    if severity:
        result = [a for a in result if a.get("severity") == severity]
    if src_ip:
        result = [a for a in result if a.get("src_ip") == src_ip]
    return result


def get_alert_summary(alerts: list[dict]) -> dict:
    """
    Return a high-level summary dict for display in the dashboard header.

    Returns:
        {
            "total": int,
            "by_type": {type: count},
            "by_severity": {severity: count},
            "top_attackers": [(ip, count), …],
        }
    """
    return {
        "total":        len(alerts),
        "by_type":      count_by_attack_type(alerts),
        "by_severity":  count_by_severity(alerts),
        "top_attackers": top_attacker_ips(alerts),
    }


# ---------------------------------------------------------------------------
# CLI entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # Demonstration with synthetic alerts
    demo_alerts = [
        {
            "timestamp":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_type": "PORT_SCAN",
            "src_ip":      "192.168.1.15",
            "dst_ip":      "10.0.0.1",
            "port":        "22,80,443,8080,3306,5432",
            "protocol":    "TCP",
            "severity":    "High",
        },
        {
            "timestamp":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_type": "HIGH_TRAFFIC",
            "src_ip":      "203.0.113.42",
            "dst_ip":      "10.0.0.1",
            "port":        "80",
            "protocol":    "UDP",
            "severity":    "Medium",
        },
        {
            "timestamp":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_type": "REPEAT_CONNECTION",
            "src_ip":      "198.51.100.7",
            "dst_ip":      "10.0.0.5",
            "port":        "22",
            "protocol":    "TCP",
            "severity":    "Medium",
        },
    ]

    print("=== Alert Manager Demo ===\n")
    for alert in demo_alerts:
        display_alert(alert, suppress_duplicates=False)

    summary = get_alert_summary(demo_alerts)
    print("\n--- Summary ---")
    print(f"Total Alerts : {summary['total']}")
    print(f"By Type      : {summary['by_type']}")
    print(f"By Severity  : {summary['by_severity']}")
    print(f"Top Attackers: {summary['top_attackers']}")
