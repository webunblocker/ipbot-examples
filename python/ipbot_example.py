#!/usr/bin/env python3
"""
IPBot API Python Example
https://ipbot.com/docs
"""

import json
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Optional


BASE_URL = "https://api.ipbot.com"


@dataclass
class Location:
    country: str
    country_code: str
    region: str
    city: str
    postal: str
    latitude: float
    longitude: float
    timezone: str


@dataclass
class Network:
    asn: str
    org: str
    radar: str


@dataclass
class Security:
    risk_score: int
    risk_reasons: list[str]
    usage_type: str
    is_datacenter: bool
    is_proxy: bool
    threat_level: str
    threat_lists: list[str]


@dataclass
class IPInfo:
    ip: str
    location: Location
    network: Network
    security: Security

    @classmethod
    def from_dict(cls, data: dict) -> "IPInfo":
        return cls(
            ip=data["ip"],
            location=Location(**data["location"]),
            network=Network(**data["network"]),
            security=Security(**data["security"]),
        )


def lookup_ip(ip: Optional[str] = None) -> IPInfo:
    """
    Lookup IP information.

    Args:
        ip: IP address to lookup. If None, auto-detects caller IP.

    Returns:
        IPInfo object with location, network, and security data.

    Raises:
        ValueError: Invalid IP address format.
        urllib.error.HTTPError: API request failed.
    """
    url = f"{BASE_URL}/{ip}" if ip else BASE_URL

    req = urllib.request.Request(url)
    req.add_header("Accept", "application/json")

    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            return IPInfo.from_dict(data)
    except urllib.error.HTTPError as e:
        if e.code == 400:
            error_data = json.loads(e.read().decode())
            raise ValueError(error_data.get("error", "Invalid request"))
        raise


def is_high_risk(info: IPInfo, threshold: int = 50) -> bool:
    """Check if IP exceeds risk threshold."""
    return info.security.risk_score >= threshold


def is_datacenter_or_proxy(info: IPInfo) -> bool:
    """Check if IP is from datacenter or proxy."""
    return info.security.is_datacenter or info.security.is_proxy


# Example usage
if __name__ == "__main__":
    # Auto-detect caller IP
    print("=== Your IP ===")
    my_ip = lookup_ip()
    print(f"IP: {my_ip.ip}")
    print(f"Location: {my_ip.location.city}, {my_ip.location.country}")
    print(f"ISP: {my_ip.network.org}")
    print(f"Risk Score: {my_ip.security.risk_score}")
    print()

    # Lookup specific IP
    print("=== Google DNS (8.8.8.8) ===")
    google_dns = lookup_ip("8.8.8.8")
    print(f"Location: {google_dns.location.city}, {google_dns.location.country}")
    print(f"ASN: {google_dns.network.asn} ({google_dns.network.org})")
    print(f"Is Datacenter: {google_dns.security.is_datacenter}")
    print()

    # Risk assessment example
    print("=== Risk Check ===")
    if is_high_risk(google_dns):
        print(f"High risk! Reasons: {google_dns.security.risk_reasons}")
    else:
        print("Low risk")

    # Error handling example
    print("\n=== Error Handling ===")
    try:
        lookup_ip("invalid-ip")
    except ValueError as e:
        print(f"Expected error: {e}")
