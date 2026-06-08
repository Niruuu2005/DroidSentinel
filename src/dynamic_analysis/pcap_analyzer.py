"""
PCAP Network Analyzer — Sprints 54-59
Parses raw network capture data from Android sandbox runs.

Operational modes:
  - Real mode: parses actual .pcap files using dpkt
  - Mock mode: uses pre-recorded synthetic PCAP JSON records

Extracts:
  - DNS queries and resolved hostnames (Sprint 57)
  - TCP/UDP connections with dst IP and port (Sprint 57)
  - Cleartext HTTP request headers, methods, paths (Sprint 58)
  - Geolocation and ASN resolution (Sprint 59, uses public APIs gracefully)
"""

import os
import re
import json
import socket
import struct
from typing import List, Dict, Any, Optional
from src.utils.logging import logger

# Optional dpkt import — falls back to mock if not available
try:
    import dpkt
    _DPKT_AVAILABLE = True
except ImportError:
    _DPKT_AVAILABLE = False
    logger.warning("dpkt not installed — PCAP analyzer will use mock/JSON fallback.")

# Optional requests for geolocation
try:
    import requests as _req
    _REQ_AVAILABLE = True
except ImportError:
    _REQ_AVAILABLE = False


# ─── Mock PCAP fixture (Sprint 88) ────────────────────────────────────────────

MOCK_PCAP_RECORDS = [
    {
        "proto": "DNS",
        "hostname": "panel.fraudops.ru",
        "dst_ip": "185.220.101.45",
        "dst_port": 53,
        "url": None,
        "method": None,
        "payload_snippet": None,
        "timestamp_offset_ms": 1200,
        "is_suspicious": 1,
    },
    {
        "proto": "TCP",
        "hostname": "panel.fraudops.ru",
        "dst_ip": "185.220.101.45",
        "dst_port": 443,
        "url": "https://panel.fraudops.ru/gate.php",
        "method": "POST",
        "payload_snippet": "victim=SBI_INDIA&otp=834521&imei=353000000000000",
        "timestamp_offset_ms": 2400,
        "is_suspicious": 1,
    },
    {
        "proto": "TCP",
        "hostname": "api.telegram.org",
        "dst_ip": "149.154.167.220",
        "dst_port": 443,
        "url": "https://api.telegram.org/bot9876543210:AAFakeToken/sendMessage",
        "method": "POST",
        "payload_snippet": "chat_id=1234567&text=OTP:834521+IMEI:353000000000000",
        "timestamp_offset_ms": 3600,
        "is_suspicious": 1,
    },
    {
        "proto": "TCP",
        "hostname": "fonts.googleapis.com",
        "dst_ip": "142.250.80.100",
        "dst_port": 443,
        "url": "https://fonts.googleapis.com/css2?family=Roboto",
        "method": "GET",
        "payload_snippet": None,
        "timestamp_offset_ms": 800,
        "is_suspicious": 0,
    },
]

# ─── Suspicious indicators ─────────────────────────────────────────────────────

SUSPICIOUS_PORT_MAP = {
    1080: "SOCKS proxy",
    4444: "Metasploit default",
    8888: "Common C2 alt port",
    31337: "Classic backdoor port",
}

SUSPICIOUS_HOSTNAME_PATTERNS = [
    re.compile(r'\.(ru|tk|cc|xyz|top|pw|ml|ga|cf|gq)$', re.IGNORECASE),
    re.compile(r'(panel|gate|bot|c2|cc|cmd|control|admin|upload)\b', re.IGNORECASE),
    re.compile(r'telegram\.org', re.IGNORECASE),
    re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'),  # raw IP as hostname
]

CLEARTEXT_EXFIL_PATTERNS = [
    re.compile(r'\botp\b\s*[:=]\s*\d{4,8}', re.IGNORECASE),
    re.compile(r'\bimei\b\s*[:=]\s*\d{14,16}', re.IGNORECASE),
    re.compile(r'\bpassword\b\s*[:=]', re.IGNORECASE),
    re.compile(r'\bpin\b\s*[:=]\s*\d{4,6}', re.IGNORECASE),
    re.compile(r'\bcvv\b\s*[:=]\s*\d{3}', re.IGNORECASE),
    re.compile(r'\baccount\b.*\d{10,18}', re.IGNORECASE),
]


def _is_suspicious_host(hostname: Optional[str], dst_ip: Optional[str], dst_port: Optional[int]) -> bool:
    if hostname:
        for pattern in SUSPICIOUS_HOSTNAME_PATTERNS:
            if pattern.search(hostname):
                return True
    if dst_port and dst_port in SUSPICIOUS_PORT_MAP:
        return True
    # Private IPs used as C2 are unusual in a real device but common in sandbox tests
    if dst_ip:
        try:
            parts = list(map(int, dst_ip.split(".")))
            if parts[0] == 10 or (parts[0] == 172 and 16 <= parts[1] <= 31):
                pass  # skip RFC1918 — common for emulator internal networking
        except Exception:
            pass
    return False


def _check_exfil(payload: Optional[str]) -> bool:
    if not payload:
        return False
    for pat in CLEARTEXT_EXFIL_PATTERNS:
        if pat.search(payload):
            return True
    return False


# ─── Geolocation (Sprint 59) ──────────────────────────────────────────────────

_GEO_CACHE: Dict[str, Dict] = {}


def _geolocate_ip(ip: str) -> Dict[str, str]:
    """Sprint 59: Resolve IP geolocation and ASN via ip-api.com (free, no key required)."""
    if ip in _GEO_CACHE:
        return _GEO_CACHE[ip]

    result = {"country": "Unknown", "asn": "Unknown", "org": "Unknown"}
    if not _REQ_AVAILABLE:
        return result

    try:
        r = _req.get(f"http://ip-api.com/json/{ip}?fields=country,org,as", timeout=5)
        if r.status_code == 200:
            data = r.json()
            result = {
                "country": data.get("country", "Unknown"),
                "asn": data.get("as", "Unknown"),
                "org": data.get("org", "Unknown"),
            }
    except Exception as e:
        logger.debug(f"Geolocation failed for {ip}: {e}")

    _GEO_CACHE[ip] = result
    return result


# ─── PCAP Analyzer core ───────────────────────────────────────────────────────

class PCAPAnalyzer:
    """
    Sprints 55-59: PCAP network capture analyzer.
    Extracts, enriches, and classifies network connections from sandbox runs.
    """

    def __init__(self, use_mock: bool = True, enable_geolocation: bool = False):
        self.use_mock = use_mock
        self.enable_geo = enable_geolocation

    def analyze(self, pcap_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Main entry point. Parses a PCAP file (or uses mock data) and returns
        a structured network analysis payload.
        """
        if self.use_mock or not pcap_path or not _DPKT_AVAILABLE:
            records = list(MOCK_PCAP_RECORDS)
            logger.info(f"PCAPAnalyzer using mock records ({len(records)} entries).")
        else:
            records = self._parse_pcap(pcap_path)
            logger.info(f"PCAPAnalyzer parsed {len(records)} records from {pcap_path}.")

        # Enrich and classify each record
        enriched = []
        for rec in records:
            r = dict(rec)

            # Mark suspicious
            if r.get("is_suspicious") is None:
                r["is_suspicious"] = int(_is_suspicious_host(
                    r.get("hostname"), r.get("dst_ip"), r.get("dst_port")
                ))

            # Check cleartext exfil
            r["has_cleartext_exfil"] = _check_exfil(r.get("payload_snippet"))

            # Geolocation
            if self.enable_geo and r.get("dst_ip"):
                geo = _geolocate_ip(r["dst_ip"])
                r["country"] = geo.get("country", "Unknown")
                r["asn"]     = geo.get("asn", "Unknown")
            else:
                r.setdefault("country", "Unknown")
                r.setdefault("asn", "Unknown")

            enriched.append(r)

        # Aggregate summaries
        suspicious = [r for r in enriched if r.get("is_suspicious")]
        exfil_hits = [r for r in enriched if r.get("has_cleartext_exfil")]
        dns_queries = [r["hostname"] for r in enriched if r.get("proto") == "DNS" and r.get("hostname")]
        unique_ips  = list({r["dst_ip"] for r in enriched if r.get("dst_ip")})

        # Telegram C2 detection
        telegram_c2 = [r for r in enriched if r.get("hostname") == "api.telegram.org"]

        return {
            "total_connections": len(enriched),
            "suspicious_connections": len(suspicious),
            "cleartext_exfil_connections": len(exfil_hits),
            "dns_queries": dns_queries,
            "unique_dst_ips": unique_ips,
            "telegram_c2_connections": len(telegram_c2),
            "connections": enriched,
            "suspicious_details": suspicious,
            "exfil_details": exfil_hits,
        }

    # ── Sprint 56: dpkt-based PCAP parsing ────────────────────────────────────

    def _parse_pcap(self, pcap_path: str) -> List[Dict[str, Any]]:
        """Sprint 56: Parse real .pcap file using dpkt."""
        records: List[Dict[str, Any]] = []
        try:
            with open(pcap_path, "rb") as f:
                pcap = dpkt.pcap.Reader(f)
                start_ts = None
                for ts, buf in pcap:
                    if start_ts is None:
                        start_ts = ts
                    offset_ms = int((ts - start_ts) * 1000)

                    try:
                        eth = dpkt.ethernet.Ethernet(buf)
                        if not isinstance(eth.data, dpkt.ip.IP):
                            continue
                        ip = eth.data
                        src_ip = socket.inet_ntoa(ip.src)
                        dst_ip = socket.inet_ntoa(ip.dst)

                        rec: Dict[str, Any] = {
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "hostname": None,
                            "timestamp_offset_ms": offset_ms,
                            "is_suspicious": None,
                            "has_cleartext_exfil": False,
                        }

                        # Sprint 57: TCP / UDP
                        if isinstance(ip.data, dpkt.tcp.TCP):
                            tcp = ip.data
                            rec["proto"] = "TCP"
                            rec["dst_port"] = tcp.dport

                            # Sprint 58: HTTP
                            if tcp.dport in (80, 8080) and tcp.data:
                                try:
                                    http = dpkt.http.Request(tcp.data)
                                    rec["method"] = http.method
                                    rec["url"] = f"http://{dst_ip}{http.uri}"
                                    rec["payload_snippet"] = str(tcp.data[:512])
                                except Exception:
                                    pass

                        elif isinstance(ip.data, dpkt.udp.UDP):
                            udp = ip.data
                            rec["proto"] = "UDP"
                            rec["dst_port"] = udp.dport

                            # Sprint 57: DNS
                            if udp.dport == 53:
                                try:
                                    dns = dpkt.dns.DNS(udp.data)
                                    for q in dns.qd:
                                        r = dict(rec)
                                        r["proto"] = "DNS"
                                        r["hostname"] = q.name
                                        records.append(r)
                                    continue
                                except Exception:
                                    pass

                        records.append(rec)
                    except Exception:
                        continue

        except Exception as e:
            logger.error(f"PCAP parse error: {e}")

        return records
