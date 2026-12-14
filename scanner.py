import ipaddress
import re
import socket
import time
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


class SSRFBlockedError(ValueError):
    """Raised when a URL resolves to a restricted private or internal network."""


def normalize_and_validate_url(raw_url: str) -> str:
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Please enter a website URL to scan.")
    if not candidate.startswith(("http://", "https://")):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS protocols are supported.")
    if not parsed.hostname:
        raise ValueError("The URL must include a valid domain name.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    hostname = parsed.hostname.lower().strip(".")
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(
        ".local"
    ):
        raise SSRFBlockedError("Scanning local or internal hostnames is restricted.")

    validate_hostname_dns(hostname)
    return candidate


def _is_ip_restricted(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)

    # Handle IPv4-mapped IPv6 addresses safely.
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_ip_restricted(str(ip_obj.ipv4_mapped))

        # Handle the standard NAT64 prefix.
        nat64_prefix = ipaddress.ip_network("64:ff9b::/96")
        if ip_obj in nat64_prefix:
            embedded_ipv4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_ip_restricted(str(embedded_ipv4))

    # Block private, local and restricted addresses.
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True

    for net in BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True

    return False


def validate_hostname_dns(hostname: str) -> None:
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    # Validate direct IP addresses.
    if ip_obj is not None:
        if _is_ip_restricted(str(ip_obj)):
            raise SSRFBlockedError(f"Blocked restricted IP address: {hostname}")
        return

    # Resolve domain names.
    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{hostname}': {exc}") from exc

    if not addr_info:
        raise ValueError(f"Domain '{hostname}' returned no DNS records.")

    # Check every resolved IP address.
    for entry in addr_info:
        ip_str = entry[4][0]

        if _is_ip_restricted(ip_str):
            raise SSRFBlockedError(
                f"Target domain resolves to a restricted internal IP ({ip_str})."
            )


def safe_fetch_with_redirects(
    url: str,
    timeout: int = 10,
    max_redirects: int = 5,
    user_agent: str = "SecureScopeAI/1.0",
) -> Tuple[requests.Response, List[str]]:
    current_url = normalize_and_validate_url(url)
    visited = [current_url]
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    }

    session = requests.Session()
    for _ in range(max_redirects + 1):
        resp = session.get(
            current_url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=False,
        )
        if resp.is_redirect or resp.is_permanent_redirect:
            location = resp.headers.get("Location")
            if not location:
                return resp, visited
            next_url = urljoin(current_url, location)
            current_url = normalize_and_validate_url(next_url)
            visited.append(current_url)
            continue
        return resp, visited

    raise ValueError("Too many HTTP redirects encountered while connecting to target.")


def _extract_set_cookie_headers(resp: requests.Response) -> List[str]:
    raw_headers = getattr(resp.raw, "headers", None)
    if raw_headers and hasattr(raw_headers, "getlist"):
        return raw_headers.getlist("Set-Cookie")
    header_val = resp.headers.get("Set-Cookie")
    return [header_val] if header_val else []


def run_security_scan(
    target_url: str,
    timeout: int = 10,
    max_redirects: int = 5,
    user_agent: str = "SecureScopeAI/1.0",
) -> Dict:
    """Perform non-destructive HTTP/TLS configuration checks on a public website."""
    normalized_url = normalize_and_validate_url(target_url)
    start_ts = time.perf_counter()
    resp, redirect_chain = safe_fetch_with_redirects(
        normalized_url,
        timeout=timeout,
        max_redirects=max_redirects,
        user_agent=user_agent,
    )
    elapsed_ms = int((time.perf_counter() - start_ts) * 1000)

    final_url = resp.url or redirect_chain[-1]
    parsed_final = urlparse(final_url)
    domain = parsed_final.hostname or urlparse(normalized_url).hostname or "unknown"
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    findings: List[Dict] = []

    # 1. HTTPS Availability Check
    uses_https = parsed_final.scheme == "https"
    hsts = headers_lower.get("strict-transport-security", "")
    if uses_https and hsts:
        findings.append(
            {
                "category": "Transport Security",
                "title": "HTTPS & HSTS Enforcement",
                "status": "PASS",
                "severity": "Info",
                "description": "The website serves traffic over HTTPS and sends a Strict-Transport-Security (HSTS) header to prevent protocol downgrade attacks.",
                "recommendation": "Keep HSTS enabled with max-age of at least 31536000 seconds and consider includeSubDomains.",
                "evidence": f"Final URL: {final_url} | HSTS: {hsts}",
            }
        )
    elif uses_https:
        findings.append(
            {
                "category": "Transport Security",
                "title": "HTTPS Active Without HSTS",
                "status": "WARNING",
                "severity": "Medium",
                "description": "The website supports HTTPS, but the Strict-Transport-Security (HSTS) header is missing. Browsers could still attempt an initial insecure HTTP connection.",
                "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to HTTPS responses.",
                "evidence": f"Final URL: {final_url} | HSTS: Missing",
            }
        )
    else:
        findings.append(
            {
                "category": "Transport Security",
                "title": "HTTPS Not Enforced",
                "status": "FAIL",
                "severity": "High",
                "description": "The final destination uses unencrypted HTTP, exposing cookies, credentials, and page content to interception.",
                "recommendation": "Install a valid TLS certificate (e.g., Let's Encrypt) and redirect all HTTP traffic to HTTPS with HSTS enabled.",
                "evidence": f"Final URL: {final_url}",
            }
        )

    # 2. Security Header Configuration Checks
    sec_headers = [
        (
            "content-security-policy",
            "Content-Security-Policy (CSP)",
            "High",
            "Restricts which scripts, styles, and resources the browser may load, providing strong defense against Cross-Site Scripting (XSS).",
            "Define a Content-Security-Policy header starting with default-src 'self' and avoid unsafe-inline scripts.",
        ),
        (
            "x-frame-options",
            "X-Frame-Options (Clickjacking Defense)",
            "Medium",
            "Prevents your pages from being embedded inside malicious third-party iframes used in clickjacking attacks.",
            "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and pair with CSP frame-ancestors).",
        ),
        (
            "x-content-type-options",
            "X-Content-Type-Options",
            "Medium",
            "Stops browsers from MIME-sniffing responses away from the declared Content-Type.",
            "Configure the server to always send 'X-Content-Type-Options: nosniff'.",
        ),
        (
            "referrer-policy",
            "Referrer-Policy",
            "Low",
            "Controls how much URL path information is shared in the Referer header when navigating to external sites.",
            "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
        ),
        (
            "permissions-policy",
            "Permissions-Policy",
            "Low",
            "Restricts browser features like camera, microphone, and geolocation from unauthorized embedded origins.",
            "Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
        ),
    ]

    for hdr_key, hdr_title, missing_sev, desc, rec in sec_headers:
        val = headers_lower.get(hdr_key)
        if val:
            if hdr_key == "x-content-type-options" and val.lower().strip() != "nosniff":
                findings.append(
                    {
                        "category": "Security Headers",
                        "title": hdr_title,
                        "status": "WARNING",
                        "severity": "Low",
                        "description": f"{hdr_title} is present but set to an unexpected value.",
                        "recommendation": rec,
                        "evidence": f"{hdr_key}: {val}",
                    }
                )
            elif hdr_key == "content-security-policy" and (
                "'unsafe-inline'" in val or "'unsafe-eval'" in val
            ):
                findings.append(
                    {
                        "category": "Security Headers",
                        "title": f"{hdr_title} Weak Directives",
                        "status": "WARNING",
                        "severity": "Medium",
                        "description": "CSP is configured, but permits unsafe-inline or unsafe-eval which weakens XSS protection.",
                        "recommendation": "Replace unsafe-inline and unsafe-eval with cryptographic nonces or hashes.",
                        "evidence": f"CSP: {val[:180]}",
                    }
                )
            else:
                findings.append(
                    {
                        "category": "Security Headers",
                        "title": hdr_title,
                        "status": "PASS",
                        "severity": "Info",
                        "description": f"{hdr_title} is properly configured on the response.",
                        "recommendation": "Continue monitoring header policy across all application routes.",
                        "evidence": f"{hdr_key}: {val[:180]}",
                    }
                )
        else:
            findings.append(
                {
                    "category": "Security Headers",
                    "title": f"Missing {hdr_title}",
                    "status": "FAIL" if missing_sev == "High" else "WARNING",
                    "severity": missing_sev,
                    "description": f"The {hdr_title} response header is absent. {desc}",
                    "recommendation": rec,
                    "evidence": f"{hdr_key}: Not present in response headers",
                }
            )

    # 3. Cookie Security Attributes
    set_cookies = _extract_set_cookie_headers(resp)
    if not set_cookies:
        findings.append(
            {
                "category": "Cookie Security",
                "title": "Session Cookie Attributes",
                "status": "PASS",
                "severity": "Info",
                "description": "The landing response does not set any cookies, minimizing unauthenticated cookie attack surface.",
                "recommendation": "When issuing session cookies after login, always set Secure, HttpOnly, and SameSite=Lax or Strict.",
                "evidence": "No Set-Cookie headers observed on initial response.",
            }
        )
    else:
        weak_cookies = []
        for raw_cookie in set_cookies:
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            lower_c = raw_cookie.lower()
            missing_flags = []
            if "secure" not in lower_c:
                missing_flags.append("Secure")
            if "httponly" not in lower_c:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower_c:
                missing_flags.append("SameSite")
            if missing_flags:
                weak_cookies.append(
                    f"{cookie_name} (missing: {', '.join(missing_flags)})"
                )

        if weak_cookies:
            findings.append(
                {
                    "category": "Cookie Security",
                    "title": "Insecure Cookie Attributes",
                    "status": (
                        "FAIL"
                        if any("HttpOnly" in w or "Secure" in w for w in weak_cookies)
                        else "WARNING"
                    ),
                    "severity": (
                        "High"
                        if any("HttpOnly" in w or "Secure" in w for w in weak_cookies)
                        else "Medium"
                    ),
                    "description": "One or more cookies lack critical protective flags (Secure, HttpOnly, or SameSite), increasing exposure to theft or CSRF.",
                    "recommendation": "Update cookie configuration to include Secure, HttpOnly, and SameSite=Lax (or Strict).",
                    "evidence": "; ".join(weak_cookies[:5]),
                }
            )
        else:
            findings.append(
                {
                    "category": "Cookie Security",
                    "title": "Cookie Security Attributes Verified",
                    "status": "PASS",
                    "severity": "Info",
                    "description": "All cookies returned by the response set Secure, HttpOnly, and SameSite attributes.",
                    "recommendation": "Keep enforcing strict cookie flags across authentication and API endpoints.",
                    "evidence": f"{len(set_cookies)} cookie(s) inspected cleanly.",
                }
            )

    # 4. Server Information Disclosure
    disclosed = []
    for info_hdr in (
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ):
        if info_hdr in headers_lower and headers_lower[info_hdr].strip():
            disclosed.append(f"{info_hdr}: {headers_lower[info_hdr].strip()}")

    has_version_digits = any(re.search(r"\d+\.\d+", item) for item in disclosed)
    if not disclosed:
        findings.append(
            {
                "category": "Information Disclosure",
                "title": "Server Banner Minimization",
                "status": "PASS",
                "severity": "Info",
                "description": "No Server, X-Powered-By, or framework version headers were exposed in the HTTP response.",
                "recommendation": "Maintain minimal response headers to reduce reconnaissance value for attackers.",
                "evidence": "Server / X-Powered-By headers stripped or omitted.",
            }
        )
    elif has_version_digits:
        findings.append(
            {
                "category": "Information Disclosure",
                "title": "Detailed Server / Framework Version Exposed",
                "status": "FAIL",
                "severity": "Medium",
                "description": "Response headers disclose specific web server or framework version numbers, making targeted CVE matching easier.",
                "recommendation": "Configure your web server (Nginx server_tokens off, Apache ServerTokens Prod) and remove X-Powered-By.",
                "evidence": " | ".join(disclosed),
            }
        )
    else:
        findings.append(
            {
                "category": "Information Disclosure",
                "title": "Server Technology Header Present",
                "status": "WARNING",
                "severity": "Low",
                "description": "Response headers reveal the underlying server or platform technology name without exact patch versions.",
                "recommendation": "Suppress X-Powered-By and minimize Server header details where possible.",
                "evidence": " | ".join(disclosed),
            }
        )

    # 5. Selected Information Exposure (HTML / Error / Comment Inspection)
    body_text = resp.text[:150000] if resp.text else ""
    soup = BeautifulSoup(body_text, "html.parser")
    exposure_signals = []

    if re.search(r"Index of /|Directory listing for", body_text, re.IGNORECASE):
        exposure_signals.append("Open directory listing signature detected")
    if re.search(
        r"(Traceback \(most recent call last\)|SQLSTATE\[|Warning: mysqli_|Fatal error:)",
        body_text,
        re.IGNORECASE,
    ):
        exposure_signals.append(
            "Verbose stack trace or database error string visible in HTML"
        )

    suspicious_comments = []
    for comment in re.findall(r"<!--(.*?)-->", body_text, re.DOTALL):
        c_low = comment.lower()
        if any(
            k in c_low
            for k in (
                "password",
                "secret",
                "apikey",
                "api_key",
                "token",
                "todo:",
                "fixme",
                "admin",
            )
        ):
            suspicious_comments.append(comment.strip()[:80])
    if suspicious_comments:
        exposure_signals.append(
            f"Potentially sensitive HTML comment(s) found ({len(suspicious_comments)})"
        )

    forms_over_http = []
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if action.lower().startswith("http://"):
            forms_over_http.append(action)
    if forms_over_http:
        exposure_signals.append(
            f"Form submits over unencrypted http:// ({forms_over_http[0]})"
        )

    if exposure_signals:
        findings.append(
            {
                "category": "Information Exposure",
                "title": "Page Content & Metadata Exposure",
                "status": (
                    "FAIL"
                    if any(
                        "stack trace" in s or "directory listing" in s or "http://" in s
                        for s in exposure_signals
                    )
                    else "WARNING"
                ),
                "severity": (
                    "High"
                    if any(
                        "stack trace" in s or "http://" in s for s in exposure_signals
                    )
                    else "Medium"
                ),
                "description": "Passive inspection of the HTML response identified potential information leakage or insecure form targets.",
                "recommendation": "Disable debug/stack trace output in production, strip internal HTML comments during build, and ensure all form actions use HTTPS.",
                "evidence": " ; ".join(exposure_signals),
            }
        )
    else:
        findings.append(
            {
                "category": "Information Exposure",
                "title": "Clean Public HTML Surface",
                "status": "PASS",
                "severity": "Info",
                "description": "No directory listings, debug stack traces, sensitive HTML comments, or insecure http:// form actions were observed.",
                "recommendation": "Continue keeping debug mode off and reviewing public assets before deployment.",
                "evidence": f"Inspected {len(body_text)} characters of response body.",
            }
        )

    # Calculate deterministic security score from findings
    score = 100
    for item in findings:
        if item["status"] == "FAIL":
            if item["severity"] == "High":
                score -= 18
            elif item["severity"] == "Medium":
                score -= 12
            else:
                score -= 8
        elif item["status"] == "WARNING":
            if item["severity"] == "High":
                score -= 10
            elif item["severity"] == "Medium":
                score -= 7
            else:
                score -= 4
    score = max(0, min(100, score))

    passed_count = sum(1 for f in findings if f["status"] == "PASS")
    warning_count = sum(1 for f in findings if f["status"] == "WARNING")
    failed_count = sum(1 for f in findings if f["status"] == "FAIL")

    if score >= 85 and failed_count == 0:
        overall_status = "Secure"
    elif score >= 65:
        overall_status = "Moderate Risk"
    elif score >= 40:
        overall_status = "High Risk"
    else:
        overall_status = "Critical"

    return {
        "target_url": normalized_url,
        "final_url": final_url,
        "domain": domain,
        "http_status": resp.status_code,
        "response_time_ms": elapsed_ms,
        "security_score": score,
        "overall_status": overall_status,
        "passed_count": passed_count,
        "warning_count": warning_count,
        "failed_count": failed_count,
        "findings": findings,
    }
