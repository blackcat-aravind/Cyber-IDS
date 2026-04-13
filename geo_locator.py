"""
geo_locator.py
==============
IP Geolocation Module.

Cybersecurity Concept:
    Attributing an attack to a geographic origin is a key step in threat
    intelligence.  While IP-based geolocation is not perfectly accurate (VPNs
    and Tor exit nodes can mask true locations), it provides a useful first-pass
    picture of attack origins and is used in virtually every SOC dashboard.

    We use the free ip-api.com REST service (no API key required, 45 req/min).
    For production use, replace with a paid service such as MaxMind GeoIP2 or
    ipinfo.io for higher accuracy and rate limits.

Features:
    - Synchronous single-IP lookup with in-memory LRU cache.
    - Batch lookup helper for processing lists of IPs.
    - Private/reserved IP detection (RFC 1918 / loopback / link-local).
    - Graceful fallback when the geolocation API is unavailable.
"""

import ipaddress
import time
from functools import lru_cache
from typing import Optional

import requests

# ---------------------------------------------------------------------------
# API configuration
# ---------------------------------------------------------------------------
GEO_API_URL = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org"
REQUEST_TIMEOUT_SEC = 5

# Minimal delay between API calls to stay within the free-tier rate limit
# (45 requests/min → ~1.3 s per request; we use 1.5 s to be safe).
_MIN_REQUEST_INTERVAL_SEC = 1.5
_last_request_time: float = 0.0

# ---------------------------------------------------------------------------
# Known private / reserved IP ranges (RFC 1918, loopback, link-local, etc.)
# We do not attempt geolocation for these.
# ---------------------------------------------------------------------------
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),           # IPv6 ULA
]


def is_private_ip(ip: str) -> bool:
    """
    Return True if *ip* is a private, loopback, or reserved address.

    Cybersecurity Note:
        Private IPs originate from inside the network; geolocation of these
        addresses would always return meaningless results.  We short-circuit
        API calls for them to save rate-limit quota.
    """
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# In-memory cache wrapping the API call
# ---------------------------------------------------------------------------
@lru_cache(maxsize=2048)
def _cached_lookup(ip: str) -> tuple:
    """
    Return a (country, country_code, lat, lon, city, isp) tuple for *ip*.
    Results are cached for the lifetime of the process (lru_cache).
    """
    global _last_request_time

    # Rate-limit guard
    elapsed = time.time() - _last_request_time
    if elapsed < _MIN_REQUEST_INTERVAL_SEC:
        time.sleep(_MIN_REQUEST_INTERVAL_SEC - elapsed)

    try:
        url = GEO_API_URL.format(ip=ip)
        resp = requests.get(url, timeout=REQUEST_TIMEOUT_SEC)
        _last_request_time = time.time()

        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                return (
                    data.get("country", "Unknown"),
                    data.get("countryCode", "??"),
                    float(data.get("lat", 0.0)),
                    float(data.get("lon", 0.0)),
                    data.get("city", "Unknown"),
                    data.get("isp", "Unknown"),
                )
    except (requests.RequestException, ValueError, KeyError):
        pass

    return ("Unknown", "??", 0.0, 0.0, "Unknown", "Unknown")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def get_location(ip: str) -> Optional[dict]:
    """
    Return a geolocation dictionary for the given IP address.

    Args:
        ip: IPv4 or IPv6 address string.

    Returns:
        Dictionary with keys: ip, country, country_code, lat, lon, city, isp.
        Returns None for private/reserved IPs.

    Example::
        >>> loc = get_location("8.8.8.8")
        >>> print(loc["country"], loc["lat"], loc["lon"])
        United States 37.751 -97.822
    """
    if not ip or ip in ("0.0.0.0", "N/A"):
        return None
    if is_private_ip(ip):
        return None  # Don't geolocate private addresses

    country, code, lat, lon, city, isp = _cached_lookup(ip)

    return {
        "ip": ip,
        "country": country,
        "country_code": code,
        "lat": lat,
        "lon": lon,
        "city": city,
        "isp": isp,
    }


def get_locations_batch(ips: list[str]) -> list[dict]:
    """
    Geolocate a list of IP addresses and return non-None results.

    Duplicate and private IPs are silently skipped.

    Args:
        ips: List of IP address strings.

    Returns:
        List of location dictionaries (may be shorter than *ips*).
    """
    seen: set[str] = set()
    results: list[dict] = []
    for ip in ips:
        if ip in seen:
            continue
        seen.add(ip)
        loc = get_location(ip)
        if loc:
            results.append(loc)
    return results


def enrich_alert_with_geo(alert: dict) -> dict:
    """
    Add geolocation data to an alert dictionary in place.

    Adds a "geo" key containing the location dict (or None if unavailable).

    Args:
        alert: Alert dictionary from intrusion_detector.

    Returns:
        The same alert dict with a "geo" key added.
    """
    src_ip = alert.get("src_ip", "")
    alert["geo"] = get_location(src_ip)
    return alert


# ---------------------------------------------------------------------------
# CLI entry-point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    test_ips = [
        "8.8.8.8",          # Google DNS – USA
        "1.1.1.1",          # Cloudflare – Australia
        "185.220.101.1",    # Tor exit node – Germany
        "192.168.1.1",      # Private – should return None
        "127.0.0.1",        # Loopback – should return None
    ]

    print("=" * 60)
    print("  IP Geolocation Demo")
    print("=" * 60)
    for ip in test_ips:
        loc = get_location(ip)
        if loc:
            print(
                f"  {ip:20s} → {loc['country']:20s} | "
                f"{loc['city']:15s} | lat={loc['lat']:.3f}, lon={loc['lon']:.3f}"
            )
        else:
            print(f"  {ip:20s} → [private/reserved – skipped]")
