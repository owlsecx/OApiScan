#!/usr/bin/env python3
# ============================================================
#              OApiScan — REST / GraphQL API Security Auditor
#     Spec | Passive Audit | Active Checks | Auth | GraphQL
#        CORS | Rate-Limit | OWASP API Top 10 | Export
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0.0  — Professional Edition
#   License : MIT
#   Python  : 3.8+
#
#   ⚠  AUTHORIZED TESTING ONLY — scan only APIs you own or have
#      written permission to assess. Default mode is PASSIVE.
#
#   Changelog v1.0.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Own OpenAPI 2.0 (Swagger) / 3.0 / 3.1 JSON parser with
#          local $ref resolution, servers / basePath, security
#          schemes, parameters, request bodies and responses
#   [NEW]  Plain endpoint-list loader ("GET /users/{id}" or URLs)
#   [NEW]  Passive endpoint audit — missing auth, unsafe verbs,
#          deprecated ops, rate-limit hints, verbose error schemas,
#          sensitive params in query, mass-assignment hints, HTTP
#          servers, weak auth schemes (basic / apiKey in query)
#   [NEW]  Active checks (opt-in with --active, urllib, rate-limited):
#          method tampering, missing-auth access, BOLA/IDOR hint,
#          CORS misconfig, security headers, verbose errors,
#          content-type confusion, enumeration / large response
#   [NEW]  Auth tester — with vs without token comparison
#   [NEW]  GraphQL — introspection detection, field-level hints
#   [NEW]  Polite rate-limit probe (small burst → 429 expected)
#   [NEW]  OWASP API Security Top 10 (2023) mapping, severity,
#          remediation, risk score
#   [NEW]  Export TXT / MD / JSON / CSV with location chooser
#   [NEW]  Full CLI mode (--spec, --url, --active, --fail-on ...)
# ============================================================

from __future__ import annotations

import argparse
import csv
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import textwrap
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple



__version__ = "1.0.0"


__edition__ = "Professional Edition"


__author__  = "khaled.s.haddad"


__website__ = "owlsec.org"



_NO_COLOR: bool = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()



# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR     = Path.home() / "OApiScan"


_CONFIG_FILE = _APP_DIR / "config.json"



_DEFAULT_UA = (f"Mozilla/5.0 (X11; Linux x86_64) OApiScan/{__version__} "
               f"(+https://{__website__}; authorized-testing)")



_DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout":          8.0,
    "user_agent":       _DEFAULT_UA,
    "verify_tls":       True,
    "delay":            0.25,     # seconds between requests (rate limit)
    "max_requests":     400,      # hard cap per scan
    "max_endpoints":    200,      # endpoints actively tested per scan
    "rate_burst":       15,       # requests in rate-limit probe
    "body_limit":       262144,   # bytes read per response
    "large_response":   1048576,  # bytes considered "large"
    "graphql_introspection": True,
    "allow_mutations":  False,
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}



# ═══════════════════════════════════════════════════════════════
# FINDING MODEL & OWASP API SECURITY TOP 10 (2023)
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]



_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}



_SEV_WEIGHT: Dict[str, int] = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}



_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}



OWASP_API: Dict[str, Tuple[str, str]] = {
    "API1": ("Broken Object Level Authorization",
             "Enforce per-object ownership checks server-side on every request that "
             "takes an object identifier; prefer random, non-guessable IDs (UUIDv4)."),
    "API2": ("Broken Authentication",
             "Require strong authentication on every non-public endpoint, use "
             "short-lived tokens in the Authorization header, never in URLs."),
    "API3": ("Broken Object Property Level Authorization",
             "Return only the properties a caller may see; reject unknown/readonly "
             "properties on input (no mass assignment); use explicit DTOs."),
    "API4": ("Unrestricted Resource Consumption",
             "Apply rate limits, quotas, pagination limits and payload/response size "
             "caps; advertise limits with RateLimit-* / Retry-After headers."),
    "API5": ("Broken Function Level Authorization",
             "Deny by default; check role/privilege for each function, especially "
             "admin and state-changing verbs (PUT/PATCH/DELETE)."),
    "API6": ("Unrestricted Access to Sensitive Business Flows",
             "Identify sensitive flows (signup, checkout, reset) and add anti-automation "
             "controls such as rate limits, CAPTCHA or device fingerprinting."),
    "API7": ("Server Side Request Forgery",
             "Validate and allow-list any user-supplied URL, block internal ranges and "
             "redirects, and isolate fetchers from internal networks."),
    "API8": ("Security Misconfiguration",
             "Harden transport (HTTPS only), CORS, security headers and error handling; "
             "disable debug output, unused verbs and introspection in production."),
    "API9": ("Improper Inventory Management",
             "Keep an accurate, versioned inventory of hosts and endpoints; retire "
             "deprecated and shadow APIs; document every exposed route."),
    "API10": ("Unsafe Consumption of APIs",
              "Validate data from third-party APIs, enforce TLS and timeouts, and never "
              "blindly follow redirects from upstream services."),
}



_HOST_SCOPED_CHECKS = {
    "cors_wildcard", "cors_wildcard_creds", "cors_reflected", "cors_null",
    "cors_headers_star", "cors_methods_wide", "rate_limit_present", "rate_limit_absent",
    "http_server", "no_security_schemes", "no_servers", "no_rate_limit_docs",
    "apikey_in_query", "basic_auth", "oauth_incomplete", "oauth_password_flow",
    "multi_version", "server_banner", "x_powered_by",
    "header_strict-transport-security", "header_x-content-type-options",
    "header_x-frame-options", "header_content-security-policy",
    "header_referrer-policy", "trace_accepted", "allow_trace", "allow_wide",
}



SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


NEVER_METHODS = {"DELETE"}          # never sent, even with --allow-mutations



# ═══════════════════════════════════════════════════════════════
# OPENAPI / SWAGGER PARSER (own implementation, no external libs)
# ═══════════════════════════════════════════════════════════════

_HTTP_VERBS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")



_SENSITIVE_PARAM = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth|"
    r"credential|ssn|credit|card|cvv|private|session)", re.I)



_ID_PARAM = re.compile(r"(^id$|_id$|Id$|ID$|uuid|guid|userId|accountId|customerId|"
                       r"orderId|resourceId|objectId)", re.I)



_ENDPOINT_LINE = re.compile(
    r"^\s*(?:(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+)?"
    r"(?P<path>/\S+|https?://\S+)\s*$", re.I)



# ═══════════════════════════════════════════════════════════════
# PASSIVE ENDPOINT AUDIT
# ═══════════════════════════════════════════════════════════════

_ADMIN_PATH = re.compile(
    r"/(admin|manage|internal|debug|console|actuator|swagger|graphql|"
    r"graphiql|playground|metrics|healthz?|env|config|backup)", re.I)



_SENSITIVE_PROP = re.compile(
    r"(password|passwd|secret|token|ssn|credit|card|cvv|private_key|"
    r"api_key|access_token|refresh_token|session)", re.I)



_VERBOSE_SCHEMA = re.compile(r"(stack|trace|exception|debug|sql|internal.?error)", re.I)



# ═══════════════════════════════════════════════════════════════
# ACTIVE CHECKS  (opt-in, GET-focused, rate-limited, benign)
# ═══════════════════════════════════════════════════════════════

_VERBOSE_BODY = re.compile(
    r"(Traceback \(most recent call last\)|Exception in thread|"
    r"Stacktrace:|SQLException|ORA-\d{5}|mysql_fetch|pg_query|"
    r"at [A-Za-z0-9_.]+\([A-Za-z0-9_./]+:\d+\)|"
    r"django\.|werkzeug\.|fastapi\.|express\.|System\.(NullReference|Argument)|"
    r"java\.lang\.|org\.springframework|/var/www/|/home/\w+/|"
    r"\"stack\"\s*:\s*\"|\"exception\"\s*:\s*\")", re.I)



_SEC_HEADERS = (
    ("strict-transport-security", "HSTS", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("x-frame-options", "X-Frame-Options", "low"),
    ("content-security-policy", "Content-Security-Policy", "info"),
    ("referrer-policy", "Referrer-Policy", "info"),
    ("cache-control", "Cache-Control", "info"),
)



# ═══════════════════════════════════════════════════════════════
# GRAPHQL HELPERS
# ═══════════════════════════════════════════════════════════════

_INTROSPECTION_QUERY = (
    "query OApiScanIntrospection{__schema{queryType{name}mutationType{name}"
    "subscriptionType{name}types{name kind fields{name}enumValues{name}}}}"
)



_FIELD_HINTS = [
    (re.compile(r"password|passwd|secret|token|apiKey|privateKey|ssn|creditCard", re.I),
     "high", "Sensitive field exposed via introspection"),
    (re.compile(r"^(admin|internal|debug|root)[A-Z_]", re.I),
     "medium", "Privileged-looking field name in schema"),
    (re.compile(r"delete|drop|destroy|purge|wipe", re.I),
     "low", "Destructive-sounding mutation / field name"),
]



# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST_REPORT: Optional[Dict[str, Any]] = None


_LAST_INV: Optional[Dict[str, Any]] = None




# ═══════════════════════════════════════════════════════════════
# REMEDIATION HELPERS & HARDENING CHEAT-SHEET
# ═══════════════════════════════════════════════════════════════

_REMEDIATION_SNIPPETS: Dict[str, str] = {
    "API1": textwrap.dedent("""\
        # Object-level authz checklist
        # 1. Resolve the object, then assert request.user owns it (or has role).
        # 2. Prefer opaque UUIDv4 identifiers over sequential integers.
        # 3. Return 404 (not 403) for objects the caller must not know exist.
        # 4. Cover every handler that takes an :id / {id} path parameter.
    """),
    "API2": textwrap.dedent("""\
        # Authentication hardening
        # - Require Authorization: Bearer <token> (never in query / fragment).
        # - Short-lived access tokens + rotating refresh tokens.
        # - Reject missing / malformed tokens with 401 + WWW-Authenticate.
        # - Lock out / rate-limit credential stuffing on /login and /token.
    """),
    "API3": textwrap.dedent("""\
        # Property-level authz / mass-assignment
        # - Define explicit input DTOs (allow-list); mark role/admin/price readOnly.
        # - Never bind raw request JSON to an ORM model.
        # - Filter response serializers so secrets never leave the API.
    """),
    "API4": textwrap.dedent("""\
        # Resource consumption controls
        # - Per-IP and per-token rate limits; return 429 + Retry-After.
        # - Emit RateLimit-Limit / RateLimit-Remaining / RateLimit-Reset.
        # - Enforce max page size, max payload bytes, max response bytes.
        # - Timeouts and concurrency limits on expensive handlers.
    """),
    "API5": textwrap.dedent("""\
        # Function-level authorization
        # - Deny by default; grant per-role on each operationId.
        # - Admin routes behind separate authz (and often separate listener).
        # - Reject unexpected verbs with 405 + Allow.
    """),
    "API8": textwrap.dedent("""\
        # Security misconfiguration
        # - HTTPS only; HSTS on the API host.
        # - Tight CORS allow-list; never reflect arbitrary / null Origin.
        # - Disable TRACE; strip Server / X-Powered-By version banners.
        # - Generic JSON errors; no stack traces in production.
        # - Disable GraphQL introspection and the GraphiQL/Playground UI.
    """),
}





# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OApiScan --spec openapi.json                     passive audit
  OApiScan --spec openapi.json --url https://api.example --active
  OApiScan --endpoints routes.txt --url https://api.example --active --cors
  OApiScan --spec openapi.json --token 'eyJ...' --active --json -o report.json
  OApiScan --graphql https://api.example/graphql
  OApiScan --spec openapi.json --active --rate --fail-on high
  OApiScan --spec openapi.json -o report.md --format md

Authorized testing only. Default mode is PASSIVE (no network).
Active checks are GET/HEAD/OPTIONS focused, rate-limited, and never send DELETE.
"""

__all__ = ['Any', 'Dict', 'List', 'MUTATING_METHODS', 'NEVER_METHODS', 'OWASP_API', 'Optional', 'Path', 'SAFE_METHODS', 'SEVERITIES', 'Tuple', '_ADMIN_PATH', '_APP_DIR', '_CONFIG_FILE', '_DEFAULT_CONFIG', '_DEFAULT_UA', '_ENDPOINT_LINE', '_EPILOG', '_FIELD_HINTS', '_HOST_SCOPED_CHECKS', '_HTTP_VERBS', '_ID_PARAM', '_INTROSPECTION_QUERY', '_LAST_INV', '_LAST_REPORT', '_NO_COLOR', '_REMEDIATION_SNIPPETS', '_SEC_HEADERS', '_SENSITIVE_PARAM', '_SENSITIVE_PROP', '_SEV_ICON', '_SEV_RANK', '_SEV_WEIGHT', '_VERBOSE_BODY', '_VERBOSE_SCHEMA', '__author__', '__edition__', '__version__', '__website__', 'annotations', 'argparse', 'csv', 'datetime', 'hashlib', 'http', 'io', 'json', 'os', 're', 'shutil', 'socket', 'ssl', 'subprocess', 'sys', 'textwrap', 'threading', 'time', 'timezone', 'traceback', 'urllib']

