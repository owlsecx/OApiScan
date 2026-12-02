from .common import *  # noqa: F401,F403
from .config import CONFIG
from .findings import dedupe_findings, finding
from .http import join_url, request, similar
from .openapi import _ep_label
from . import http



# ═══════════════════════════════════════════════════════════════
# PATH MATERIALISATION (for active checks)
# ═══════════════════════════════════════════════════════════════

def _sample_value(param: Dict[str, Any], alt: bool = False) -> str:
    name = param.get("name", "id")
    typ = (param.get("type") or "string").lower()
    if typ in ("integer", "number", "int32", "int64"):
        return "2" if alt else "1"
    if typ == "boolean":
        return "false" if alt else "true"
    if _ID_PARAM.search(name) or name.lower() in ("id", "uuid"):
        return ("00000000-0000-4000-8000-000000000002" if alt
                else "00000000-0000-4000-8000-000000000001")
    if "email" in name.lower():
        return "user2@example.com" if alt else "user@example.com"
    return "alt" if alt else "test"



def materialise_path(path: str, params: List[Dict[str, Any]], alt: bool = False) -> str:
    """Replace {param} placeholders with benign sample values."""
    out = path
    for p in params:
        if p.get("in") == "path":
            out = out.replace("{" + p["name"] + "}",
                              urllib.parse.quote(str(_sample_value(p, alt)), safe=""))
    # leftover placeholders
    out = re.sub(r"\{[^}/]+\}", "1" if not alt else "2", out)
    return out



def resolve_target(ep: Dict[str, Any], base: str) -> str:
    if ep.get("full_url"):
        return ep["full_url"]
    path = materialise_path(ep["path"], ep.get("parameters") or [])
    if not base:
        servers = ep.get("servers") or []
        base = servers[0] if servers else ""
    if not base:
        raise ValueError(f"no base URL to resolve {ep['path']}")
    return join_url(base, path)



def auth_headers(token: str = "", extra: Optional[List[str]] = None) -> Dict[str, str]:
    h: Dict[str, str] = {}
    if token:
        if ":" in token and not token.lower().startswith("bearer "):
            # "Header-Name: value" form
            k, _, v = token.partition(":")
            h[k.strip()] = v.strip()
        elif token.lower().startswith("bearer ") or token.lower().startswith("basic "):
            h["Authorization"] = token
        else:
            h["Authorization"] = f"Bearer {token}"
    for item in extra or []:
        if ":" not in item:
            continue
        k, _, v = item.partition(":")
        h[k.strip()] = v.strip()
    return h



def _is_https(url: str) -> bool:
    return urllib.parse.urlsplit(url).scheme.lower() == "https"



def _pick_endpoints(inv: Dict[str, Any], limit: int) -> List[Dict[str, Any]]:
    eps = list(inv.get("endpoints") or [])
    # Prefer GET / HEAD; keep a few state-changing ones for method-tamper only
    gets = [e for e in eps if e["method"] in ("GET", "HEAD")]
    others = [e for e in eps if e["method"] not in ("GET", "HEAD", "OPTIONS")]
    picks = gets[: max(1, limit - 5)] + others[:5]
    return picks[:limit]



def check_security_headers(resp: Dict[str, Any], endpoint: str) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if resp.get("error") or not resp.get("status"):
        return ff
    hdrs = resp.get("headers") or {}
    url = resp.get("url", "")
    for key, name, sev in _SEC_HEADERS:
        if key == "strict-transport-security" and not _is_https(url):
            continue
        if key not in hdrs:
            if key == "cache-control":
                continue  # only flag if body looks sensitive — handled below
            ff.append(finding("API8", f"header_{key}", sev,
                              f"Missing security header: {name}",
                              endpoint=endpoint, mode="active",
                              fix=f"Add a hardened {name} response header."))
    # cache on authenticated / sensitive looking responses
    if "cache-control" not in hdrs and resp.get("status") == 200:
        body = resp.get("body") or ""
        if _SENSITIVE_PROP.search(body) or "authorization" in (endpoint or "").lower():
            ff.append(finding("API8", "cache_sensitive", "medium",
                              "Sensitive-looking response lacks Cache-Control",
                              endpoint=endpoint, mode="active",
                              fix="Send Cache-Control: no-store on authenticated responses."))
    server = hdrs.get("server", "")
    if server and re.search(r"(apache|nginx|iis|jetty|tomcat|werkzeug|uvicorn)/[\d.]+",
                            server, re.I):
        ff.append(finding("API8", "server_banner", "info",
                          f"Server banner discloses version: {server[:60]}",
                          endpoint=endpoint, mode="active",
                          fix="Suppress or genericise the Server header."))
    powered = hdrs.get("x-powered-by", "")
    if powered:
        ff.append(finding("API8", "x_powered_by", "low",
                          f"X-Powered-By discloses stack: {powered[:60]}",
                          endpoint=endpoint, mode="active",
                          fix="Remove the X-Powered-By header."))
    return ff



def check_verbose_errors(resp: Dict[str, Any], endpoint: str) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    body = resp.get("body") or ""
    if not body:
        return ff
    if _VERBOSE_BODY.search(body):
        m = _VERBOSE_BODY.search(body)
        ff.append(finding("API8", "verbose_error", "high",
                          "Response body exposes stack traces or internal detail",
                          endpoint=endpoint, mode="active",
                          evidence=(m.group(0) if m else body[:120]),
                          fix="Return generic error bodies; keep diagnostics in server logs."))
    # HTML error pages on API endpoints
    ct = (resp.get("headers") or {}).get("content-type", "")
    if resp.get("status", 0) >= 400 and "text/html" in ct.lower():
        ff.append(finding("API8", "html_error", "low",
                          "API returned an HTML error page",
                          endpoint=endpoint, mode="active",
                          detail=f"status={resp['status']} content-type={ct}",
                          fix="Return structured JSON/Problem+JSON errors from API routes."))
    return ff



def check_cors(url: str, endpoint: str, headers: Dict[str, str]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    evil = "https://evil.example"
    probes = [
        ("reflected", evil),
        ("null", "null"),
    ]
    for label, origin in probes:
        h = dict(headers)
        h["Origin"] = origin
        resp = request(url, "GET", headers=h)
        if resp.get("error"):
            continue
        hdrs = resp.get("headers") or {}
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        if not acao:
            continue
        if acao == "*":
            sev = "high" if acac == "true" else "medium"
            ff.append(finding("API8", "cors_wildcard", sev,
                              "CORS Access-Control-Allow-Origin is '*'",
                              endpoint=endpoint, mode="active",
                              evidence=f"ACAO=* ACAC={acac or '(absent)'}",
                              fix="Reflect only allow-listed origins; never combine * with credentials."))
            if acac == "true":
                ff.append(finding("API8", "cors_wildcard_creds", "critical",
                                  "CORS wildcard combined with Access-Control-Allow-Credentials",
                                  endpoint=endpoint, mode="active",
                                  fix="Browsers reject this combo; servers must not emit it."))
        elif acao == origin or (label == "null" and acao == "null"):
            sev = "critical" if label == "null" or acac == "true" else "high"
            ff.append(finding("API8", f"cors_{label}", sev,
                              f"CORS reflects attacker Origin ({label})",
                              endpoint=endpoint, mode="active",
                              evidence=f"Origin={origin} → ACAO={acao} ACAC={acac or '(absent)'}",
                              fix="Allow-list trusted origins; never reflect arbitrary / null Origin."))
        # also run a preflight for interesting cases
    # OPTIONS preflight
    h = dict(headers)
    h["Origin"] = evil
    h["Access-Control-Request-Method"] = "PUT"
    h["Access-Control-Request-Headers"] = "authorization,content-type"
    pre = request(url, "OPTIONS", headers=h)
    if not pre.get("error"):
        hdrs = pre.get("headers") or {}
        acam = hdrs.get("access-control-allow-methods", "")
        if re.search(r"\bDELETE\b", acam, re.I) and re.search(r"\bPUT\b|\bPATCH\b", acam, re.I):
            ff.append(finding("API5", "cors_methods_wide", "low",
                              "CORS preflight allows a wide set of methods",
                              endpoint=endpoint, mode="active",
                              evidence=f"ACAM={acam[:120]}",
                              fix="Allow only the methods each route actually needs."))
        acah = hdrs.get("access-control-allow-headers", "")
        if acah.strip() == "*":
            ff.append(finding("API8", "cors_headers_star", "medium",
                              "CORS Access-Control-Allow-Headers is '*'",
                              endpoint=endpoint, mode="active",
                              fix="Enumerate the headers the API needs."))
    return dedupe_findings(ff)



def check_method_tamper(url: str, declared: str, endpoint: str,
                        headers: Dict[str, str]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    # Only probe safe / uncommon verbs against a known URL
    candidates = ["PUT", "PATCH", "DELETE", "TRACE"]
    # Never send DELETE body; still try TRACE/PUT as method-only (may 405)
    # DELETE is blocked by request(); TRACE may be refused by some stacks
    for verb in candidates:
        if verb == declared:
            continue
        allow = verb in ("PUT", "PATCH") and bool(CONFIG.get("allow_mutations"))
        # For method tampering we try the verb; request() refuses DELETE always,
        # and refuses PUT/PATCH unless allow_mutations. Use OPTIONS/HEAD/TRACE first.
        if verb in ("PUT", "PATCH", "DELETE") and not allow:
            # Use an OPTIONS probe advertising the verb instead of sending it
            continue
        resp = request(url, verb if verb != "DELETE" else "OPTIONS", headers=headers,
                       allow_mutation=allow)
        if resp.get("error"):
            continue
        st = resp.get("status", 0)
        if verb == "TRACE" and st and st < 400:
            ff.append(finding("API8", "trace_accepted", "high",
                              "TRACE method appears to be accepted",
                              endpoint=endpoint, mode="active",
                              evidence=f"status={st}",
                              fix="Disable TRACE on the origin and all proxies."))
        elif st and st < 400 and verb in MUTATING_METHODS:
            ff.append(finding("API5", "unexpected_verb", "high",
                              f"Undeclared {verb} method returned success ({st})",
                              endpoint=endpoint, mode="active",
                              detail=f"Declared method was {declared}.",
                              fix="Reject unexpected verbs with 405 and an Allow header."))
    # Always try OPTIONS to read Allow
    opt = request(url, "OPTIONS", headers=headers)
    if not opt.get("error"):
        allow_h = (opt.get("headers") or {}).get("allow", "")
        if allow_h and re.search(r"\bTRACE\b", allow_h, re.I):
            ff.append(finding("API8", "allow_trace", "medium",
                              "Allow header advertises TRACE",
                              endpoint=endpoint, mode="active",
                              evidence=f"Allow: {allow_h[:80]}"))
        if allow_h and len(re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b",
                                      allow_h, re.I)) >= 5:
            ff.append(finding("API5", "allow_wide", "low",
                              "Allow header advertises many verbs",
                              endpoint=endpoint, mode="active",
                              evidence=f"Allow: {allow_h[:100]}"))
    # HEAD should match GET status when both work
    if declared == "GET":
        g = request(url, "GET", headers=headers)
        h = request(url, "HEAD", headers=headers)
        if (not g.get("error") and not h.get("error")
                and g.get("status") and h.get("status")
                and g["status"] != h["status"]
                and {g["status"], h["status"]} <= {200, 204, 301, 302, 304}):
            pass  # minor; ignore
    return ff



def check_missing_auth(url: str, endpoint: str, with_auth: Dict[str, str],
                       public: bool) -> List[Dict[str, str]]:
    """Hit a supposedly-protected path without credentials; expect 401/403."""
    ff: List[Dict[str, str]] = []
    if public and not with_auth:
        return ff  # already flagged passively; nothing to compare
    # unauth request
    bare = {k: v for k, v in with_auth.items()
            if k.lower() not in ("authorization", "x-api-key", "api-key", "x-auth-token")}
    # drop common auth headers
    bare = {k: v for k, v in (with_auth or {}).items()
            if not re.search(r"^(authorization|x-api-key|api-key|x-auth-token|"
                             r"x-access-token|cookie)$", k, re.I)}
    unauth = request(url, "GET", headers=bare or {"Accept": "application/json"})
    if unauth.get("error"):
        return ff
    st = unauth.get("status", 0)
    if with_auth:
        authd = request(url, "GET", headers=with_auth)
        if authd.get("error"):
            # still evaluate unauth alone
            authd = {"status": 0, "body": "", "error": authd["error"]}
        if st and st < 400:
            if public:
                ff.append(finding("API2", "public_ok", "info",
                                  "Unauthenticated access returned success (documented public)",
                                  endpoint=endpoint, mode="active",
                                  evidence=f"status={st}"))
            else:
                # protected-looking endpoint reachable without token
                if not authd.get("error") and authd.get("status") and similar(unauth, authd):
                    ff.append(finding("API2", "auth_bypass_same", "critical",
                                      "Authenticated and anonymous responses are equivalent",
                                      endpoint=endpoint, mode="active",
                                      evidence=f"unauth={st} auth={authd.get('status')}",
                                      fix="Reject anonymous callers with 401 and enforce authz."))
                else:
                    ff.append(finding("API2", "missing_auth_access", "high",
                                      f"Protected path reachable without credentials (HTTP {st})",
                                      endpoint=endpoint, mode="active",
                                      detail="Expected 401/403 for anonymous access.",
                                      fix="Return 401 Unauthorized and challenge for credentials."))
        elif st in (401, 403):
            ff.append(finding("API2", "auth_enforced", "info",
                              f"Anonymous access correctly rejected (HTTP {st})",
                              endpoint=endpoint, mode="active"))
        # broken auth: token ignored (same body as unauth) but both succeed
        if (not authd.get("error") and authd.get("status", 0) < 400 and st < 400
                and similar(unauth, authd) and with_auth):
            # already added auth_bypass_same above; ensure present
            pass
    else:
        # no token supplied — if non-public and succeeds, warn
        if not public and st and st < 400:
            ff.append(finding("API2", "anon_success", "medium",
                              f"Endpoint returned HTTP {st} without credentials",
                              endpoint=endpoint, mode="active",
                              detail="Supply --token/--header to compare authenticated behaviour.",
                              fix="Require authentication and return 401 for anonymous callers."))
        elif st in (401, 403):
            ff.append(finding("API2", "auth_required", "info",
                              f"Endpoint requires authentication (HTTP {st})",
                              endpoint=endpoint, mode="active"))
    return ff



def check_bola_hint(ep: Dict[str, Any], base: str, headers: Dict[str, str]) -> List[Dict[str, str]]:
    """Swap a numeric / id-like path param and compare responses (BOLA/IDOR hint)."""
    ff: List[Dict[str, str]] = []
    id_params = [p for p in (ep.get("parameters") or [])
                 if p.get("in") == "path" and (p.get("id_like") or
                                               p.get("type") in ("integer", "number", "int32", "int64"))]
    if not id_params or ep["method"] not in ("GET", "HEAD"):
        return ff
    try:
        url_a = join_url(base, materialise_path(ep["path"], ep.get("parameters") or [], alt=False)) \
            if not ep.get("full_url") else ep["full_url"]
        url_b = join_url(base, materialise_path(ep["path"], ep.get("parameters") or [], alt=True)) \
            if not ep.get("full_url") else ep["full_url"]
    except ValueError:
        return ff
    if url_a == url_b:
        return ff
    a = request(url_a, "GET", headers=headers)
    b = request(url_b, "GET", headers=headers)
    if a.get("error") or b.get("error"):
        return ff
    label = _ep_label(ep)
    sa, sb = a.get("status", 0), b.get("status", 0)
    # Both succeed with different IDs and similar-sized JSON → possible IDOR surface
    if sa == 200 and sb == 200:
        if similar(a, b):
            ff.append(finding("API1", "bola_identical", "medium",
                              "Different object IDs returned near-identical bodies",
                              endpoint=label, mode="active",
                              evidence=f"{url_a} vs {url_b}",
                              fix="Confirm the caller owns both objects; return 404 for others."))
        else:
            # different bodies for different IDs — surface exists; ownership unknown
            ff.append(finding("API1", "bola_surface", "low",
                              "Object-level access by ID succeeded for two identifiers",
                              endpoint=label, mode="active",
                              detail="Verify ownership checks (BOLA/IDOR) with a second user token.",
                              evidence=f"status_a={sa} status_b={sb} size_a={a.get('size')} size_b={b.get('size')}",
                              fix="Enforce per-object authorization on every request."))
    elif sa == 200 and sb in (401, 403, 404) and not headers:
        pass
    return ff



def check_content_type(url: str, endpoint: str, headers: Dict[str, str]) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    # Send an unexpected Content-Type on GET (harmless) and inspect Accept handling
    h = dict(headers)
    h["Accept"] = "text/html, application/xml;q=0.9"
    resp = request(url, "GET", headers=h)
    if resp.get("error"):
        return ff
    ct = (resp.get("headers") or {}).get("content-type", "")
    if resp.get("status") == 200 and ct.startswith("text/html") and "json" not in ct.lower():
        ff.append(finding("API8", "ct_html", "low",
                          "API endpoint returned text/html for a data Accept probe",
                          endpoint=endpoint, mode="active",
                          evidence=f"Content-Type: {ct[:80]}",
                          fix="Negotiate application/json (or problem+json) for API routes."))
    # charset / missing content-type
    if resp.get("status") == 200 and not ct:
        ff.append(finding("API8", "ct_missing", "medium",
                          "Successful response has no Content-Type header",
                          endpoint=endpoint, mode="active",
                          fix="Always send an explicit Content-Type."))
    return ff



def check_enumeration(resp: Dict[str, Any], endpoint: str) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    if resp.get("error") or resp.get("status") != 200:
        return ff
    size = int(resp.get("size") or 0)
    body = resp.get("body") or ""
    if size >= int(CONFIG.get("large_response", 1048576)) or resp.get("truncated"):
        ff.append(finding("API4", "large_response", "medium",
                          f"Large response body ({size:,} bytes) — possible unbounded listing",
                          endpoint=endpoint, mode="active",
                          fix="Require pagination, enforce max page size, and cap response bytes."))
    # naive array enumeration hint
    if re.search(r'^\s*\[\s*\{', body) and body.count("{") > 50:
        ff.append(finding("API4", "big_collection", "low",
                          "Response looks like a large unpaginated JSON collection",
                          endpoint=endpoint, mode="active",
                          evidence=f"~{body.count('{')} objects, {size} bytes",
                          fix="Add cursor/limit pagination and default page sizes."))
    return ff



def check_rate_limit(url: str, endpoint: str, headers: Dict[str, str],
                     burst: Optional[int] = None) -> List[Dict[str, str]]:
    ff: List[Dict[str, str]] = []
    n = int(burst if burst is not None else CONFIG.get("rate_burst", 15))
    n = max(3, min(n, 40))
    saw_429 = False
    saw_retry = False
    statuses: List[int] = []
    # temporarily tighten delay for the burst, then restore
    old_delay = http.LIMITER.delay
    http.LIMITER.delay = min(old_delay, 0.05)
    try:
        for _ in range(n):
            r = request(url, "GET", headers=headers)
            if r.get("error"):
                break
            st = int(r.get("status") or 0)
            statuses.append(st)
            hdrs = r.get("headers") or {}
            if st == 429:
                saw_429 = True
            if hdrs.get("retry-after") or any(k.startswith("ratelimit") or k.startswith("x-ratelimit")
                                              for k in hdrs):
                saw_retry = True
            if saw_429:
                break
    finally:
        http.LIMITER.delay = old_delay
    if saw_429 or saw_retry:
        ff.append(finding("API4", "rate_limit_present", "info",
                          "Rate limiting observed (429 or RateLimit-* / Retry-After)",
                          endpoint=endpoint, mode="active",
                          evidence=f"burst={n} statuses={statuses[:10]}"))
    else:
        ff.append(finding("API4", "rate_limit_absent", "medium",
                          f"No 429 / RateLimit headers after a burst of {n} requests",
                          endpoint=endpoint, mode="active",
                          evidence=f"statuses={statuses[:12]}",
                          fix="Apply per-IP / per-token rate limits and emit RateLimit-* headers."))
    return ff
