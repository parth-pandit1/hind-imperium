"""Indicator refanging, classification, and private/reserved address blocking.

Strictly offline parsing only: never resolves DNS or connects to target hosts.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

IndicatorType = Literal["hash", "url", "domain", "ip"]

MAX_INDICATOR_LENGTH = 2048

HEX_RE = re.compile(r"^[a-f0-9]+$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$")
SCHEME_PREFIX_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://", re.IGNORECASE)

INTERNAL_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".intranet",
    ".arpa",
)
NON_TLD_EXTENSIONS = {
    "exe",
    "dll",
    "sys",
    "bat",
    "cmd",
    "vbs",
    "ps1",
    "tmp",
    "bak",
    "log",
    "bin",
    "txt",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "zip",
    "rar",
    "7z",
    "sample",
}


class IndicatorValidationError(ValueError):
    """Raised when an indicator is empty, oversized, or malformed."""


class PrivateIndicatorError(ValueError):
    """Raised when an indicator targets a private, loopback, link-local, or reserved address."""


@dataclass(frozen=True)
class ClassifiedIndicator:
    raw: str
    cleaned: str
    was_cleaned: bool
    indicator_type: IndicatorType
    subtype: str | None = None


def refang_indicator(raw: str) -> tuple[str, bool]:
    """Trim whitespace and refang hxxp/hxxps/[.]/(.)/[:] while reporting if modified."""
    trimmed = raw.strip()
    cleaned = trimmed.replace("[:]", ":").replace("[.]", ".").replace("(.)", ".")
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned, cleaned != trimmed


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    in_cgnat = isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in cgnat
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or in_cgnat
    )


def _try_parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_internal_hostname(ascii_host: str, *, in_url: bool = False) -> bool:
    if ascii_host == "localhost" or any(
        ascii_host.endswith(sfx) for sfx in INTERNAL_HOST_SUFFIXES
    ):
        return True
    return bool(in_url and "." not in ascii_host and LABEL_RE.match(ascii_host))


def _validate_public_domain(raw_host: str, *, in_url: bool = False) -> str:
    host = raw_host.rstrip(".")
    if not host or " " in host or len(host) > 253:
        raise IndicatorValidationError("Invalid domain or hostname format.")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise IndicatorValidationError("Invalid internationalized domain name.") from exc

    if _is_internal_hostname(ascii_host, in_url=in_url):
        raise PrivateIndicatorError(
            f"'{host}' is a private/reserved address or internal hostname and will not be queried."
        )

    labels = ascii_host.split(".")
    if len(labels) < 2 or len(ascii_host) > 253:
        raise IndicatorValidationError("Domain must include a valid public TLD.")

    if not all(LABEL_RE.match(label) for label in labels):
        raise IndicatorValidationError("Domain contains invalid hostname characters.")

    tld = labels[-1]
    if tld in NON_TLD_EXTENSIONS or not TLD_RE.match(tld):
        raise IndicatorValidationError(f"'.{tld}' is not a supported public top-level domain.")

    return ascii_host


TYPE_DESCRIPTIONS: dict[IndicatorType, str] = {
    "hash": "a valid MD5, SHA1, or SHA256 hash",
    "ip": "a valid public IPv4 or IPv6 address",
    "domain": "a valid public domain name",
    "url": "a valid http:// or https:// URL",
}


def _classify_auto(raw_value: str) -> ClassifiedIndicator:
    """Validate, refang, and auto-classify input as hash, ip, url, or domain."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise IndicatorValidationError("Indicator input cannot be empty.")

    if len(raw_value.strip()) > MAX_INDICATOR_LENGTH:
        raise IndicatorValidationError(
            f"Indicator exceeds maximum length of {MAX_INDICATOR_LENGTH} characters."
        )

    cleaned, was_cleaned = refang_indicator(raw_value)
    if len(cleaned) > MAX_INDICATOR_LENGTH:
        raise IndicatorValidationError(
            f"Indicator exceeds maximum length of {MAX_INDICATOR_LENGTH} characters."
        )

    # 1. Hash (MD5=32, SHA1=40, SHA256=64 hex)
    lowered = cleaned.lower()
    if HEX_RE.match(lowered) and len(lowered) in {32, 40, 64}:
        algo = "sha256" if len(lowered) == 64 else "sha1" if len(lowered) == 40 else "md5"
        return ClassifiedIndicator(
            raw=raw_value.strip(),
            cleaned=lowered,
            was_cleaned=was_cleaned,
            indicator_type="hash",
            subtype=algo,
        )

    # 2. URL (http / https)
    scheme_match = SCHEME_PREFIX_RE.match(cleaned)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in {"http", "https"}:
            raise IndicatorValidationError("Only http:// and https:// URLs are supported.")

        parsed = urlsplit(cleaned)
        if not parsed.netloc or not parsed.hostname:
            raise IndicatorValidationError("URL must contain a valid hostname or IP.")

        try:
            port = parsed.port
        except ValueError as exc:
            raise IndicatorValidationError("URL contains an invalid port number.") from exc

        host_ip = _try_parse_ip(parsed.hostname)
        if host_ip is not None:
            if _is_non_public_ip(host_ip):
                raise PrivateIndicatorError(
                    f"'{host_ip}' is a private/reserved address and will not be queried."
                )
            norm_host = (
                f"[{host_ip}]"
                if isinstance(host_ip, ipaddress.IPv6Address)
                else str(host_ip)
            )
        else:
            norm_host = _validate_public_domain(parsed.hostname, in_url=True)

        netloc = f"{norm_host}:{port}" if port is not None else norm_host
        normalized_url = urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
        return ClassifiedIndicator(
            raw=raw_value.strip(),
            cleaned=normalized_url,
            was_cleaned=was_cleaned,
            indicator_type="url",
        )

    # 3. IP (IPv4 / IPv6)
    ip_obj = _try_parse_ip(cleaned)
    if ip_obj is not None:
        if _is_non_public_ip(ip_obj):
            raise PrivateIndicatorError(
                f"'{ip_obj}' is a private/reserved address and will not be queried."
            )
        return ClassifiedIndicator(
            raw=raw_value.strip(),
            cleaned=str(ip_obj),
            was_cleaned=was_cleaned,
            indicator_type="ip",
            subtype="ipv6" if isinstance(ip_obj, ipaddress.IPv6Address) else "ipv4",
        )

    # 4. Domain (hostname with public TLD, punycode allowed)
    if "/" in cleaned or ":" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned:
        raise IndicatorValidationError(
            "Invalid indicator. Include http:// or https:// for full URLs."
        )

    normalized_domain = _validate_public_domain(cleaned)
    return ClassifiedIndicator(
        raw=raw_value.strip(),
        cleaned=normalized_domain,
        was_cleaned=was_cleaned,
        indicator_type="domain",
    )


def classify_indicator(
    raw_value: str,
    expected_type: IndicatorType | None = None,
) -> ClassifiedIndicator:
    """Validate, refang, and classify input, optionally enforcing expected_type."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise IndicatorValidationError("Indicator input cannot be empty.")
    if len(raw_value.strip()) > MAX_INDICATOR_LENGTH:
        raise IndicatorValidationError(
            f"Indicator exceeds maximum length of {MAX_INDICATOR_LENGTH} characters."
        )

    try:
        result = _classify_auto(raw_value)
    except PrivateIndicatorError:
        raise
    except IndicatorValidationError as exc:
        if expected_type is not None and expected_type != "domain":
            raise IndicatorValidationError(
                f"Invalid {expected_type} input. Expected {TYPE_DESCRIPTIONS[expected_type]}."
            ) from exc
        raise

    if expected_type is not None and result.indicator_type != expected_type:
        raise IndicatorValidationError(
            f"Expected {TYPE_DESCRIPTIONS[expected_type]}, "
            f"got {result.indicator_type}. Switch to the {result.indicator_type.upper()} section."
        )

    return result
