"""
DEX Analyzer Module - Sprints 23-29
Performs static string extraction and pattern-based scanning on DEX files
extracted from APK packages. No execution or dynamic analysis is performed.
"""

import re
import math
import zipfile
import struct
from typing import Dict, Any, List, Optional, Set
from src.utils.logging import logger

# ─── IOC Regex Patterns (Sprints 25-26) ─────────────────────────────────────

# URLs and network resources
_RE_URL = re.compile(
    r'https?://[A-Za-z0-9\-._~:/?#\[\]@!$&\'()*+,;=%]{4,256}',
    re.IGNORECASE
)
_RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,5}'
    r'(?:com|net|org|io|ru|tk|cc|xyz|top|pw|ml|ga|cf|gq|info|biz|me|co)\b'
)
_RE_IP = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{0,2})\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{0,2})\b'
)

# Contact / C2 credentials
_RE_PHONE = re.compile(
    r'(?:\+|00)?(?:[1-9][0-9]{1,3}[-\s]?)?'
    r'(?:\([0-9]{1,4}\)[-\s]?)?[0-9]{6,12}'
)
_RE_EMAIL = re.compile(
    r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[a-zA-Z]{2,6}\b'
)
_RE_TELEGRAM_BOT = re.compile(
    r'(?:bot[0-9]{7,12}:[A-Za-z0-9_\-]{30,50}|t\.me/[A-Za-z0-9_]{4,32})',
    re.IGNORECASE
)

# ─── Sensitive API Keyword Patterns (Sprint 27) ──────────────────────────────

SENSITIVE_API_SIGNATURES = [
    # SMS dispatching
    "sendTextMessage", "sendMultipartTextMessage",
    "SmsManager", "SMSManager",
    # Accessibility abuse
    "performGlobalAction", "dispatchGesture",
    "AccessibilityService", "AccessibilityNodeInfo",
    "TYPE_VIEW_CLICKED", "findAccessibilityNodeInfosByText",
    # Clipboard harvesting
    "ClipboardManager", "getPrimaryClip", "setPrimaryClip",
    # Screen overlay
    "TYPE_SYSTEM_ALERT", "TYPE_APPLICATION_OVERLAY",
    "SYSTEM_ALERT_WINDOW",
    # Device admin abuse
    "DevicePolicyManager", "resetPassword", "lockNow",
    # Camera / microphone stealth
    "Camera.open", "startRecording", "MediaRecorder",
    # Contact exfiltration
    "ContactsContract",
    # Keylogging / input capture
    "onAccessibilityEvent", "getSource", "getText",
    # Network / C2 comms
    "HttpURLConnection", "OkHttpClient", "Retrofit",
    # Dynamic code loading
    "DexClassLoader", "PathClassLoader", "loadClass",
    "Runtime.exec", "ProcessBuilder",
    # Package enumeration
    "getInstalledPackages", "queryIntentActivities",
]

# ─── Bank Brand Impersonation Keywords (Sprint 28) ───────────────────────────

BANK_BRAND_KEYWORDS = [
    # International
    "paypal", "wellsfargo", "chase", "bankofamerica", "citibank",
    "hsbc", "barclays", "santander", "deutsche", "bnpparibas",
    "commerzbank", "credit-suisse",
    # Indian banking
    "sbi", "statebank", "hdfc", "icici", "axis", "kotak",
    "pnb", "punjab national", "canara", "bankofbaroda", "ubi",
    "unionbank", "boi", "bankofindia", "idfc", "yesbank",
    "paytm", "phonepe", "gpay", "googlepay", "bharatpe",
    "upi", "bhim",
    # Payment / Fintech
    "amazon pay", "amazonpay", "flipkart", "snapdeal",
    "razorpay", "cashfree",
]

# ─── High Entropy Threshold for Obfuscation Detection (Sprint 29) ────────────

ENTROPY_THRESHOLD = 4.5          # Shannon entropy bits above which a string is suspicious
SHORT_CLASS_PATTERN = re.compile(r'^[a-z]{1,3}$')   # a, ab, abc style obfuscation names
MIN_SUSPICIOUS_STRING_LEN = 6    # Avoid flagging short common strings
MIN_ENTROPY_STRING_LEN = 16      # Only score entropy for long strings (meaningful signal)


def _shannon_entropy(s: str) -> float:
    """Compute the Shannon entropy of a string in bits."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    entropy = -sum((c / length) * math.log2(c / length) for c in freq.values())
    return entropy


def _extract_dex_strings(dex_bytes: bytes) -> List[str]:
    """
    Sprint 24: Extract human-readable strings from raw DEX byte arrays.
    Uses the DEX string table section (offset at 0x38 in the DEX header) when
    the magic bytes are present, otherwise falls back to printable-run extraction.
    """
    strings: List[str] = []

    # ── Attempt structured DEX string table parsing ──────────────────────────
    try:
        if dex_bytes[:4] == b'dex\n':
            # DEX header: string_ids_size at offset 0x38, string_ids_off at 0x3C
            string_ids_size = struct.unpack_from('<I', dex_bytes, 0x38)[0]
            string_ids_off  = struct.unpack_from('<I', dex_bytes, 0x3C)[0]

            for i in range(min(string_ids_size, 50_000)):   # safety cap
                str_data_off = struct.unpack_from('<I', dex_bytes, string_ids_off + i * 4)[0]
                if str_data_off >= len(dex_bytes):
                    break

                # Read ULEB128 length
                offset = str_data_off
                length = 0
                shift = 0
                while offset < len(dex_bytes):
                    byte = dex_bytes[offset]
                    offset += 1
                    length |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7

                # Read the string bytes
                raw = dex_bytes[offset: offset + length]
                try:
                    decoded = raw.decode('utf-8', errors='ignore')
                    if decoded:
                        strings.append(decoded)
                except Exception:
                    pass
            logger.debug(f"DEX string table extracted {len(strings)} strings via structured parser.")
            return strings
    except Exception as e:
        logger.warning(f"Structured DEX string extraction failed: {e}. Falling back to printable run.")

    # ── Fallback: printable byte-run extraction ──────────────────────────────
    pattern = re.compile(rb'[\x20-\x7E]{4,}')
    for match in pattern.finditer(dex_bytes):
        try:
            strings.append(match.group(0).decode('ascii', errors='ignore'))
        except Exception:
            pass
    logger.debug(f"Printable run extraction yielded {len(strings)} strings.")
    return strings


class DEXAnalyzer:
    """
    Sprint 23-29: Extracts and scans DEX file buffers from APK packages.
    Produces structured IOC, sensitive API, impersonation, and obfuscation findings.
    """

    @staticmethod
    def analyze(apk_file_path: str) -> Dict[str, Any]:
        """
        Main entry: extract DEX files from the APK zip, scan all strings,
        and return a consolidated findings payload.
        """
        logger.info(f"Starting DEX analysis on: {apk_file_path}")

        all_strings: List[str] = []

        # Sprint 23: Extract DEX file buffers
        try:
            with zipfile.ZipFile(apk_file_path, 'r') as apk_zip:
                dex_files = [n for n in apk_zip.namelist()
                             if n.endswith('.dex') or n == 'classes.dex']

                if not dex_files:
                    logger.warning("No DEX files found in APK. IOC/string scan skipped.")
                else:
                    for dex_name in dex_files:
                        logger.debug(f"Processing DEX: {dex_name}")
                        dex_bytes = apk_zip.read(dex_name)
                        dex_strings = _extract_dex_strings(dex_bytes)
                        all_strings.extend(dex_strings)
                        logger.info(f"  {dex_name}: {len(dex_strings)} strings extracted.")

        except zipfile.BadZipFile:
            logger.warning(f"File is not a valid ZIP/APK: {apk_file_path}. Returning empty DEX result.")
            return DEXAnalyzer._empty_result()
        except Exception as e:
            logger.error(f"DEX extraction failed: {e}")
            return DEXAnalyzer._empty_result()

        if not all_strings:
            logger.warning("No strings extracted from DEX files.")
            return DEXAnalyzer._empty_result()

        # Run all scan passes
        iocs           = DEXAnalyzer._scan_iocs(all_strings)                    # Sprints 25-26
        sensitive_apis = DEXAnalyzer._scan_sensitive_apis(all_strings)          # Sprint 27
        bank_hits      = DEXAnalyzer._scan_bank_impersonation(all_strings)      # Sprint 28
        obfuscation    = DEXAnalyzer._scan_obfuscation(all_strings)             # Sprint 29

        result = {
            "total_strings_scanned": len(all_strings),
            "iocs": iocs,
            "sensitive_apis": sensitive_apis,
            "bank_impersonation": bank_hits,
            "obfuscation": obfuscation,
        }

        logger.info(
            f"DEX scan complete — strings={len(all_strings)}, "
            f"urls={len(iocs['urls'])}, ips={len(iocs['ips'])}, "
            f"apis={len(sensitive_apis)}, bank_hits={len(bank_hits)}, "
            f"obfuscation_score={obfuscation['score']}"
        )
        return result

    # ─── Sprint 25-26: IOC scanning ─────────────────────────────────────────

    @staticmethod
    def _scan_iocs(strings: List[str]) -> Dict[str, Any]:
        urls: Set[str] = set()
        domains: Set[str] = set()
        ips: Set[str] = set()
        phones: Set[str] = set()
        emails: Set[str] = set()
        telegram_bots: Set[str] = set()

        for s in strings:
            for m in _RE_URL.findall(s):
                urls.add(m)
            for m in _RE_IP.findall(s):
                # Exclude common version strings (e.g., 1.0.0.0)
                if not re.match(r'^[01]\.\d+\.\d+\.\d+$', m):
                    ips.add(m)
            for m in _RE_EMAIL.findall(s):
                emails.add(m)
            for m in _RE_TELEGRAM_BOT.findall(s):
                telegram_bots.add(m)
            # Domain scan only on shorter strings to reduce noise
            if len(s) < 512:
                for m in _RE_DOMAIN.findall(s):
                    domains.add(m)

        return {
            "urls": sorted(urls),
            "domains": sorted(domains),
            "ips": sorted(ips),
            "emails": sorted(emails),
            "telegram_bots": sorted(telegram_bots),
        }

    # ─── Sprint 27: Sensitive API patterns ─────────────────────────────────

    @staticmethod
    def _scan_sensitive_apis(strings: List[str]) -> List[str]:
        """Return de-duplicated list of sensitive API signatures found in DEX strings."""
        combined = "\n".join(strings)
        found: Set[str] = set()
        for sig in SENSITIVE_API_SIGNATURES:
            if sig in combined:
                found.add(sig)
        return sorted(found)

    # ─── Sprint 28: Bank brand impersonation ────────────────────────────────

    @staticmethod
    def _scan_bank_impersonation(strings: List[str]) -> List[str]:
        """Return list of bank/fintech brand keywords matched in DEX strings."""
        combined = " ".join(strings).lower()
        hits: List[str] = []
        for brand in BANK_BRAND_KEYWORDS:
            if brand.lower() in combined:
                hits.append(brand)
        return hits

    # ─── Sprint 29: Obfuscation indicators ─────────────────────────────────

    @staticmethod
    def _scan_obfuscation(strings: List[str]) -> Dict[str, Any]:
        """
        Compute obfuscation indicators:
        - High Shannon entropy strings (base64/encrypted payloads)
        - Prevalence of single/double-letter class-style names
        Returns a score 0-100 and list of indicator strings.
        """
        high_entropy_strings: List[str] = []
        short_class_count = 0

        for s in strings:
            # Entropy check on longer strings
            if len(s) >= MIN_ENTROPY_STRING_LEN:
                ent = _shannon_entropy(s)
                if ent >= ENTROPY_THRESHOLD:
                    high_entropy_strings.append(s[:80])   # Truncate for storage

            # Short class name check (single/double letter identifiers)
            if SHORT_CLASS_PATTERN.match(s):
                short_class_count += 1

        total = max(len(strings), 1)
        short_ratio = short_class_count / total

        # Score formula: entropy hits weighted 60%, short class ratio 40%
        entropy_score = min(len(high_entropy_strings) / max(total * 0.01, 1), 1.0) * 60
        short_score   = min(short_ratio / 0.15, 1.0) * 40
        obfuscation_score = round(entropy_score + short_score, 1)

        return {
            "score": obfuscation_score,
            "high_entropy_string_count": len(high_entropy_strings),
            "short_class_name_count": short_class_count,
            "sample_high_entropy_strings": high_entropy_strings[:10],   # First 10 samples
        }

    @staticmethod
    def _empty_result() -> Dict[str, Any]:
        return {
            "total_strings_scanned": 0,
            "iocs": {"urls": [], "domains": [], "ips": [], "emails": [], "telegram_bots": []},
            "sensitive_apis": [],
            "bank_impersonation": [],
            "obfuscation": {
                "score": 0.0,
                "high_entropy_string_count": 0,
                "short_class_name_count": 0,
                "sample_high_entropy_strings": [],
            },
        }
