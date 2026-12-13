#!/usr/bin/env python3
"""Spot suspicious URLs offline, without ever visiting them.

Heuristic checker: it never makes a network request, so it is safe to run on
a link you do not trust. A high score means "slow down and verify through an
official channel" -- it is not proof that a site is malicious, and a low
score is not a guarantee that a site is safe.

Built with AI assistance under Mohamed's supervision and review.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlparse

# Brands frequently impersonated, mapped to a domain that legitimately uses
# the name. If the brand appears anywhere except that registrable domain,
# it is a classic impersonation signal.
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "microsoft": "microsoft.com",
    "outlook": "outlook.com",
    "google": "google.com",
    "gmail": "gmail.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "netflix": "netflix.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

# TLDs that appear disproportionately in throwaway phishing domains.
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "link", "gq", "cf", "tk", "ml", "ga"}

LURE_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "secure", "security", "account", "update", "confirm", "password",
    "recover", "unlock", "suspended", "billing", "wallet",
)


@dataclass
class Finding:
    points: int
    reason: str


@dataclass
class Report:
    url: str
    score: int
    verdict: str  # "low", "medium", or "high"
    findings: list[Finding] = field(default_factory=list)


def _registrable_domain(host: str) -> str:
    """Last two labels of a host (good enough for heuristic brand checks)."""
    labels = [p for p in host.split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url(raw: str) -> Report:
    url = raw.strip()
    findings: list[Finding] = []

    def add(points: int, reason: str) -> None:
        findings.append(Finding(points, reason))

    if not url:
        return Report(url, 100, "high", [Finding(100, "empty URL")])

    # A scheme-less string like "paypal.com@evil.example" still parses if we
    # give urlparse a scheme to anchor on.
    candidate = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "https://" + url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    scheme = parsed.scheme.lower()

    if not host:
        return Report(url, 100, "high", [Finding(100, "no host could be parsed")])

    if scheme not in ("http", "https"):
        add(40, f"unusual scheme '{scheme}://' (not http/https)")
    elif scheme == "http":
        add(10, "plain http:// — credentials would travel unencrypted")

    if parsed.username or parsed.password or "@" in parsed.netloc:
        add(35, "contains '@' userinfo — the real host is what follows the '@'")

    if _is_ip(host):
        add(30, "host is a raw IP address instead of a domain name")
    if host.startswith("xn--") or ".xn--" in host:
        add(25, "punycode host (xn--) — possible look-alike / homograph domain")
    if any(ord(c) > 127 for c in host):
        add(25, "host contains non-ASCII characters — possible homograph trick")

    labels = [p for p in host.split(".") if p]
    registrable = _registrable_domain(host)
    subdomains = labels[:-2] if len(labels) > 2 else []

    if len(subdomains) >= 3:
        add(15, f"{len(subdomains)} subdomains — deep nesting hides the real domain")
    if host.count("-") >= 3:
        add(10, "many hyphens in the host — common in throwaway look-alike domains")
    digit_ratio = sum(c.isdigit() for c in host) / max(len(host), 1)
    if digit_ratio > 0.3 and not _is_ip(host):
        add(10, "host is mostly digits")
    if len(host) > 40:
        add(10, "unusually long host name")
    if len(url) > 120:
        add(5, "unusually long URL")

    tld = labels[-1] if labels else ""
    if tld in RISKY_TLDS:
        add(15, f"'.{tld}' endings are common in throwaway phishing domains")
    if registrable in SHORTENERS or host in SHORTENERS:
        add(20, "URL shortener — the real destination is hidden")

    try:
        port = parsed.port
    except ValueError:
        port = None
        add(20, "invalid port in URL")
    if port and port not in (80, 443):
        add(15, f"non-standard port :{port}")

    # Brand impersonation: brand name present, but not on its real domain.
    # Include userinfo: "google.com@evil.example" impersonates via the part
    # before the '@', which is not the host at all.
    haystack = unquote(parsed.netloc + parsed.path).lower()
    for brand, legit in BRAND_DOMAINS.items():
        if brand in haystack and registrable != legit and not host.endswith("." + legit):
            add(40, f"mentions '{brand}' but the real domain is '{registrable}', not {legit}")
            break

    host_words = [w for w in LURE_WORDS if w in host]
    if host_words and registrable not in BRAND_DOMAINS.values():
        add(15, f"pressure words in the host itself: {', '.join(sorted(set(host_words)))}")

    if re.search(r"%[0-9a-fA-F]{2}", parsed.netloc):
        add(20, "percent-encoded characters in the host part")
    if ".." in parsed.path or "//" in parsed.path:
        add(5, "odd path ('..' or '//')")

    score = min(100, sum(f.points for f in findings))
    verdict = "high" if score >= 50 else "medium" if score >= 25 else "low"
    return Report(url, score, verdict, findings)


def format_report(report: Report) -> str:
    lines = [f"[{report.verdict.upper()} risk, score {report.score}/100] {report.url}"]
    for finding in report.findings:
        lines.append(f"  +{finding.points:<3} {finding.reason}")
    if not report.findings:
        lines.append("  no suspicious signals found (not a guarantee of safety)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Spot suspicious URLs offline — never visits the link."
    )
    parser.add_argument("urls", nargs="*", help="URLs to check (or read from stdin)")
    parser.add_argument("--json", action="store_true", help="output JSON")
    args = parser.parse_args(argv)

    urls = args.urls or [line.strip() for line in sys.stdin if line.strip()]
    if not urls:
        parser.print_usage(sys.stderr)
        return 2

    reports = [analyze_url(u) for u in urls]
    if args.json:
        print(json.dumps([asdict(r) for r in reports], ensure_ascii=False, indent=2))
    else:
        print("\n\n".join(format_report(r) for r in reports))
    return 1 if any(r.verdict == "high" for r in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())
