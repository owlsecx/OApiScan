from .common import *  # noqa: F401,F403
from .checks import _pick_endpoints, auth_headers, check_bola_hint, check_content_type, check_cors, check_enumeration, check_method_tamper, check_missing_auth, check_rate_limit, check_security_headers, check_verbose_errors, resolve_target
from .config import CONFIG
from .findings import dedupe_findings, finding, risk_label, risk_score, severity_counts, sort_findings
from .graphql import audit_graphql
from .http import normalize_base, request, reset_limiter
from .openapi import _ep_label
from .ui import progress_bar, stamp, warn
from . import http



def audit_passive(inv: Dict[str, Any]) -> List[Dict[str, str]]:
    """Analyse the inventory without making network calls."""
    ff: List[Dict[str, str]] = []
    schemes = inv.get("security_schemes") or {}
    endpoints = inv.get("endpoints") or []
    source = inv.get("source", "openapi")

    # ── inventory / documentation quality ──
    if not endpoints:
        ff.append(finding("API9", "empty_inventory", "high",
                          "No endpoints discovered in the specification",
                          fix="Provide a complete OpenAPI document or endpoint list."))
        return ff
    if source == "openapi" and not schemes and not inv.get("global_security"):
        ff.append(finding("API2", "no_security_schemes", "medium",
                          "OpenAPI document declares no security schemes",
                          detail="No components.securitySchemes / securityDefinitions found.",
                          fix="Document authentication schemes and attach them to operations."))
    if not inv.get("servers") or inv["servers"] == [""]:
        ff.append(finding("API9", "no_servers", "low",
                          "No servers / host declared in the specification",
                          detail="Active checks need --url to resolve absolute targets."))

    # weak auth scheme designs
    for name, sch in schemes.items():
        stype = (sch.get("type") or "").lower()
        sin = (sch.get("in") or "").lower()
        sscheme = (sch.get("scheme") or "").lower()
        if stype == "apikey" and sin == "query":
            ff.append(finding("API2", "apikey_in_query", "high",
                              f"API key scheme '{name}' is passed in the query string",
                              detail="Query parameters leak via logs, Referer and browser history.",
                              fix="Move the API key to a header (e.g. X-API-Key or Authorization)."))
        if stype == "basic" or sscheme == "basic":
            ff.append(finding("API2", "basic_auth", "medium",
                              f"Security scheme '{name}' uses HTTP Basic authentication",
                              detail="Basic auth sends credentials on every request and is rarely MFA-ready.",
                              fix="Prefer OAuth2 / OIDC bearer tokens with short lifetimes."))
        if stype == "oauth2" and not sch.get("flows"):
            ff.append(finding("API2", "oauth_incomplete", "low",
                              f"OAuth2 scheme '{name}' has no flows documented",
                              mode="passive"))

    seen_paths: Dict[str, List[str]] = {}
    for ep in endpoints:
        label = _ep_label(ep)
        path = ep["path"]
        method = ep["method"]
        seen_paths.setdefault(path, []).append(method)

        # missing auth
        if ep.get("public") and method not in ("OPTIONS", "HEAD"):
            sev = "high"
            if _ADMIN_PATH.search(path) or method in ("PUT", "PATCH", "DELETE", "POST"):
                sev = "critical"
            # skip known-public list sources lightly
            if source == "list" and not _ADMIN_PATH.search(path) and method == "GET":
                sev = "medium"
            ff.append(finding(
                "API2" if method in ("GET", "HEAD", "OPTIONS") else "API5",
                "missing_auth", sev,
                f"Endpoint appears to require no authentication",
                endpoint=label,
                detail=("No security requirement attached (or empty security: [])."
                        if source == "openapi" else
                        "Endpoint list has no auth metadata — treat as unverified."),
                fix="Attach a security requirement and enforce it server-side."))

        # deprecated still present
        if ep.get("deprecated"):
            ff.append(finding("API9", "deprecated", "medium",
                              "Deprecated operation still documented / reachable",
                              endpoint=label,
                              fix="Retire the operation and remove it from the inventory."))

        # sensitive params in query / path
        for p in ep.get("parameters") or []:
            if p.get("sensitive") and p.get("in") in ("query", "path"):
                ff.append(finding("API2", "sensitive_in_url", "high",
                                  f"Sensitive parameter '{p['name']}' accepted in {p['in']}",
                                  endpoint=label,
                                  detail="Secrets in URLs leak via logs, proxies and Referer.",
                                  fix="Accept secrets only in headers or the request body."))
            if p.get("id_like") and p.get("in") == "path" and p.get("type") in ("integer", "number", "int32", "int64"):
                ff.append(finding("API1", "sequential_id", "medium",
                                  f"Numeric object identifier '{p['name']}' in path",
                                  endpoint=label,
                                  detail="Guessable sequential IDs make BOLA / IDOR easier.",
                                  fix="Use opaque UUIDs and enforce ownership checks."))

        # mass-assignment / property-level hints from body props
        body_props = ep.get("body_props") or []
        for prop in body_props:
            if re.search(r"(role|is_admin|admin|privilege|permission|verified|balance|price)",
                         prop, re.I):
                ff.append(finding("API3", "mass_assignment", "high",
                                  f"Writable property '{prop}' may enable privilege / value tampering",
                                  endpoint=label,
                                  detail="Clients should not be able to set role/admin/price fields.",
                                  fix="Use an allow-list DTO; mark privileged fields readOnly."))
            if _SENSITIVE_PROP.search(prop) and method == "GET":
                ff.append(finding("API3", "sensitive_response_prop", "medium",
                                  f"Response may expose sensitive property '{prop}'",
                                  endpoint=label))

        # verbose error schemas
        for code, meta in (ep.get("responses") or {}).items():
            if meta.get("verbose") or any(_VERBOSE_SCHEMA.search(x) for x in meta.get("props") or []):
                ff.append(finding("API8", "verbose_error_schema", "low",
                                  f"Response {code} schema suggests verbose / debug error detail",
                                  endpoint=label,
                                  evidence=meta.get("description", ""),
                                  fix="Return generic error messages; log details server-side only."))
            for prop in meta.get("props") or []:
                if _SENSITIVE_PROP.search(prop):
                    ff.append(finding("API3", "sensitive_in_response", "medium",
                                      f"Response {code} includes sensitive property '{prop}'",
                                      endpoint=label))

        # admin / debug surfaces
        if _ADMIN_PATH.search(path):
            ff.append(finding("API5" if "admin" in path.lower() else "API8",
                              "sensitive_surface", "high",
                              "Sensitive or debug-style surface exposed in inventory",
                              endpoint=label,
                              fix="Restrict by network / role; disable debug endpoints in production."))

        # no rate-limit documentation hints (info)
        # (detected better actively; flag once globally below)

        # TRACE enabled in spec
        if method == "TRACE":
            ff.append(finding("API8", "trace_enabled", "medium",
                              "TRACE method documented — often enables XST attacks",
                              endpoint=label,
                              fix="Disable TRACE on the origin and reverse proxies."))

    # verbs allowed — flag wide verb surfaces on one path
    for path, verbs in seen_paths.items():
        if len(verbs) >= 5:
            ff.append(finding("API5", "wide_verbs", "low",
                              f"Path exposes many verbs: {', '.join(sorted(verbs))}",
                              endpoint=f"* {path}",
                              fix="Expose only the verbs that are required."))
        if "DELETE" in verbs and "PUT" in verbs and "PATCH" in verbs:
            ff.append(finding("API5", "full_crud", "info",
                              "Full CRUD surface (PUT+PATCH+DELETE) on one resource",
                              endpoint=f"* {path}",
                              detail="Ensure function-level authorization is enforced per verb."))

    if source == "openapi":
        ff.append(finding("API4", "no_rate_limit_docs", "info",
                          "Specification does not document rate-limit behaviour",
                          detail="Look for RateLimit-* headers or 429 responses during active tests.",
                          fix="Document quotas and return 429 + Retry-After under load."))

    return dedupe_findings(ff)



# ═══════════════════════════════════════════════════════════════
# ACTIVE ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════

def audit_active(inv: Dict[str, Any], base: str = "", token: str = "",
                 extra_headers: Optional[List[str]] = None,
                 do_cors: bool = True, do_rate: bool = False,
                 rate_burst: Optional[int] = None,
                 progress: bool = True) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    headers = auth_headers(token, extra_headers)
    limit = int(CONFIG.get("max_endpoints", 200))
    picks = _pick_endpoints(inv, limit)
    if not picks:
        return ff
    if not base:
        servers = inv.get("servers") or []
        base = servers[0] if servers else ""
    if base:
        try:
            base = normalize_base(base)
        except ValueError as e:
            warn(f"Base URL issue: {e}")
    total = len(picks)
    cors_done = False
    rate_done = False

    for i, ep in enumerate(picks, 1):
        label = _ep_label(ep)
        if progress and sys.stderr.isatty():
            sys.stderr.write("\r" + progress_bar(i, total, label=label[:40]) + "   ")
            sys.stderr.flush()
        try:
            url = resolve_target(ep, base)
        except ValueError:
            ff.append(finding("API9", "unresolvable", "low",
                              "Cannot resolve absolute URL (no --url / servers)",
                              endpoint=label, mode="active"))
            continue

        # Primary GET (or declared safe method)
        method = ep["method"] if ep["method"] in SAFE_METHODS else "GET"
        resp = request(url, method, headers=headers)
        if resp.get("error") and "budget" in resp["error"]:
            warn(resp["error"])
            break
        if not resp.get("error"):
            ff.extend(check_security_headers(resp, label))
            ff.extend(check_verbose_errors(resp, label))
            ff.extend(check_enumeration(resp, label))
            ff.extend(check_content_type(url, label, headers))

        # Missing / broken auth
        ff.extend(check_missing_auth(url, label, headers, bool(ep.get("public"))))

        # Method tampering (safe probes)
        ff.extend(check_method_tamper(url, ep["method"], label, headers))

        # BOLA / IDOR hint
        if ep["method"] in ("GET", "HEAD"):
            ff.extend(check_bola_hint(ep, base, headers))

        # CORS once per host (first successful URL)
        if do_cors and not cors_done and not resp.get("error"):
            ff.extend(check_cors(url, label, headers))
            cors_done = True

        # Rate-limit probe once
        if do_rate and not rate_done and not resp.get("error"):
            ff.extend(check_rate_limit(url, label, headers, rate_burst))
            rate_done = True

    if progress and sys.stderr.isatty():
        sys.stderr.write("\n")
        sys.stderr.flush()
    return dedupe_findings(ff)



def run_audit(inv: Dict[str, Any], base: str = "", token: str = "",
              extra_headers: Optional[List[str]] = None,
              active: bool = False, do_cors: bool = False, do_rate: bool = False,
              rate_burst: Optional[int] = None,
              graphql_url: str = "",
              progress: bool = True) -> Dict[str, Any]:
    """Run passive (+ optional active / GraphQL) audit and return a report dict."""
    reset_limiter()
    t0 = time.monotonic()
    findings = audit_passive(inv)
    graphql_details: Dict[str, Any] = {}
    if active or do_cors or do_rate:
        if not base and not (inv.get("servers") or [""])[0]:
            warn("Active checks need a base URL (--url) or servers in the spec.")
        else:
            findings.extend(audit_active(
                inv, base=base, token=token, extra_headers=extra_headers,
                do_cors=do_cors or active, do_rate=do_rate,
                rate_burst=rate_burst, progress=progress))
    if graphql_url:
        try:
            gurl = normalize_base(graphql_url)
        except ValueError:
            gurl = graphql_url
        gff, graphql_details = audit_graphql(gurl, auth_headers(token, extra_headers))
        findings.extend(gff)
    findings = sort_findings(dedupe_findings(findings))
    score = risk_score(findings)
    label, _ = risk_label(score)
    return {
        "tool": "OApiScan",
        "version": __version__,
        "timestamp": stamp(),
        "mode": "active" if (active or do_cors or do_rate or graphql_url) else "passive",
        "inventory": {
            "title": inv.get("info", {}).get("title", ""),
            "api_version": inv.get("info", {}).get("version", ""),
            "oas": inv.get("info", {}).get("oas", ""),
            "source": inv.get("source", ""),
            "servers": inv.get("servers", []),
            "endpoint_count": len(inv.get("endpoints") or []),
            "security_schemes": list((inv.get("security_schemes") or {}).keys()),
        },
        "endpoints": [
            {"method": e["method"], "path": e["path"], "deprecated": e.get("deprecated"),
             "public": e.get("public"), "security": e.get("security"),
             "operation_id": e.get("operation_id"), "summary": e.get("summary")}
            for e in (inv.get("endpoints") or [])
        ],
        "findings": findings,
        "counts": severity_counts(findings),
        "risk_score": score,
        "risk_label": label,
        "graphql": graphql_details,
        "requests_used": http.LIMITER.used,
        "elapsed": round(time.monotonic() - t0, 3),
        "base": base,
    }



def audit_passive_extra(inv: Dict[str, Any]) -> List[Dict[str, str]]:
    """Additional passive rules layered on top of audit_passive()."""
    ff: List[Dict[str, str]] = []
    endpoints = inv.get("endpoints") or []
    schemes = inv.get("security_schemes") or {}

    # HTTP (non-TLS) servers
    for s in inv.get("servers") or []:
        if isinstance(s, str) and s.lower().startswith("http://"):
            ff.append(finding("API8", "http_server", "high",
                              "Specification advertises a cleartext http:// server",
                              evidence=s,
                              fix="Serve the API exclusively over HTTPS."))

    # oauth2 password flow
    for name, sch in schemes.items():
        flows = sch.get("flows") or []
        if isinstance(flows, dict):
            flow_names = list(flows.keys())
        else:
            flow_names = [str(x) for x in flows]
        if any(str(f).lower() in ("password", "accesscode") for f in flow_names):
            if "password" in [str(f).lower() for f in flow_names]:
                ff.append(finding("API2", "oauth_password_flow", "medium",
                                  f"OAuth2 scheme '{name}' documents the password flow",
                                  detail="Resource-owner password credentials are discouraged.",
                                  fix="Prefer authorization-code + PKCE."))

    # path collision / shadow versioning hints
    versions = set()
    for ep in endpoints:
        m = re.search(r"/(v\d+)(/|$)", ep["path"], re.I)
        if m:
            versions.add(m.group(1).lower())
    if len(versions) >= 2:
        ff.append(finding("API9", "multi_version", "info",
                          f"Multiple API versions exposed: {', '.join(sorted(versions))}",
                          detail="Ensure old versions are retired on a published schedule.",
                          fix="Document deprecation windows and remove shadow hosts."))

    # file upload / SSRF-ish parameter names
    for ep in endpoints:
        label = _ep_label(ep)
        for p in ep.get("parameters") or []:
            n = p.get("name", "")
            if re.search(r"(url|uri|callback|webhook|redirect|next|return|target|fetch|proxy)",
                         n, re.I) and p.get("in") in ("query", "path"):
                ff.append(finding("API7", "ssrf_param", "medium",
                                  f"Parameter '{n}' may accept a caller-controlled URL",
                                  endpoint=label,
                                  fix="Allow-list schemes/hosts; block link-local & cloud metadata ranges."))
            if re.search(r"(file|upload|path|filename|document)", n, re.I):
                ff.append(finding("API4", "upload_param", "low",
                                  f"Parameter '{n}' suggests file / path handling",
                                  endpoint=label,
                                  fix="Validate content types, size limits and storage paths."))
        for prop in ep.get("body_props") or []:
            if re.search(r"(url|uri|callback|webhook|avatar|image_url|link)", prop, re.I):
                ff.append(finding("API7", "ssrf_body_prop", "medium",
                                  f"Body property '{prop}' may trigger server-side fetches",
                                  endpoint=label,
                                  fix="Do not fetch caller URLs without an allow-list."))

    # empty 401/403 documentation on supposedly protected ops
    for ep in endpoints:
        if ep.get("public"):
            continue
        codes = set((ep.get("responses") or {}).keys())
        if codes and not ({"401", "403"} & codes) and ep["method"] not in ("OPTIONS", "HEAD"):
            ff.append(finding("API2", "no_401_documented", "low",
                              "Protected operation does not document 401/403 responses",
                              endpoint=_ep_label(ep),
                              fix="Document authentication failure responses in the OpenAPI spec."))

    # wildcard path params that look like catch-alls
    for ep in endpoints:
        if re.search(r"\{(path|proxy|rest|splat).*\}", ep["path"], re.I):
            ff.append(finding("API5", "catch_all_path", "medium",
                              "Catch-all path parameter may forward arbitrary routes",
                              endpoint=_ep_label(ep),
                              fix="Avoid opaque proxy paths; validate forwarded targets."))

    return dedupe_findings(ff)




# Patch audit_passive to include extra rules via wrapper used by run_audit
_AUDIT_PASSIVE_CORE = audit_passive



def audit_passive(inv: Dict[str, Any]) -> List[Dict[str, str]]:  # type: ignore[misc]
    return dedupe_findings(_AUDIT_PASSIVE_CORE(inv) + audit_passive_extra(inv))
