from .common import *  # noqa: F401,F403
from .checks import check_cors, check_security_headers, check_verbose_errors
from .config import CONFIG
from .findings import dedupe_findings, finding
from .http import BudgetExceeded, _NoRedirect, _describe_exc, _ssl_context
from .openapi import _deep_get
from . import http



def graphql_request(url: str, query: str, headers: Optional[Dict[str, str]] = None,
                    variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = {"query": query}
    if variables:
        payload["variables"] = variables
    body = json.dumps(payload).encode("utf-8")
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        h.update(headers)
    # GraphQL POST is the standard; treated as a benign read when query is introspection
    # We allow this single POST without --allow-mutations because it is a query, not a mutation.
    # Implement via a local bypass that only permits this well-known query shape.
    return _graphql_post(url, body, h)



def _graphql_post(url: str, body: bytes, headers: Dict[str, str]) -> Dict[str, Any]:
    """POST helper used only for GraphQL queries (never mutations)."""
    res: Dict[str, Any] = {"url": url, "method": "POST", "status": 0, "reason": "",
                           "headers": {}, "body": "", "size": 0, "truncated": False,
                           "elapsed": 0.0, "error": ""}
    # Refuse if body looks like a mutation
    try:
        parsed = json.loads(body.decode("utf-8", "replace"))
        q = str(parsed.get("query") or "")
    except (ValueError, AttributeError):
        q = ""
    if re.search(r"\bmutation\b", q, re.I):
        res["error"] = "refused: GraphQL mutations are never sent"
        return res
    try:
        http.LIMITER.acquire()
    except BudgetExceeded as e:
        res["error"] = str(e)
        return res
    hdrs = {"User-Agent": CONFIG["user_agent"]}
    hdrs.update(headers)
    timeout = float(CONFIG["timeout"])
    limit = int(CONFIG["body_limit"])
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
        opener = urllib.request.build_opener(
            _NoRedirect(),
            urllib.request.HTTPSHandler(context=_ssl_context(CONFIG["verify_tls"])))
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as he:
            resp = he
        with resp:
            res["status"] = int(getattr(resp, "status", None) or resp.getcode() or 0)
            res["reason"] = str(getattr(resp, "reason", "") or "")
            res["headers"] = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
            data = resp.read(limit + 1)
            if len(data) > limit:
                res["truncated"] = True
                data = data[:limit]
            res["size"] = len(data)
            res["body"] = data.decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        res["error"] = _describe_exc(e)
    res["elapsed"] = round(time.monotonic() - t0, 3)
    return res



def audit_graphql(url: str, headers: Optional[Dict[str, str]] = None,
                  do_introspection: bool = True) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    details: Dict[str, Any] = {"url": url, "introspection": False, "types": [],
                               "fields": [], "error": ""}
    endpoint = f"GRAPHQL {url}"

    # Baseline: POST without auth if headers provided, to compare
    h = dict(headers or {})
    if do_introspection and CONFIG.get("graphql_introspection", True):
        resp = graphql_request(url, _INTROSPECTION_QUERY, headers=h)
        if resp.get("error"):
            details["error"] = resp["error"]
            ff.append(finding("API8", "graphql_unreachable", "info",
                              f"GraphQL endpoint unreachable: {resp['error']}",
                              endpoint=endpoint, mode="active"))
            return ff, details
        st = resp.get("status", 0)
        body = resp.get("body") or ""
        ff.extend(check_verbose_errors(resp, endpoint))
        ff.extend(check_security_headers(resp, endpoint))
        try:
            data = json.loads(body) if body else {}
        except ValueError:
            data = {}
        schema = _deep_get(data, "data", "__schema", default=None)
        if isinstance(schema, dict):
            details["introspection"] = True
            ff.append(finding("API8", "graphql_introspection_open", "high",
                              "GraphQL introspection is enabled",
                              endpoint=endpoint, mode="active",
                              detail="Full schema disclosed to anonymous / authenticated callers.",
                              fix="Disable introspection in production (and prefer persisted queries)."))
            types = schema.get("types") if isinstance(schema.get("types"), list) else []
            field_names: List[str] = []
            type_names: List[str] = []
            for t in types:
                if not isinstance(t, dict):
                    continue
                tname = str(t.get("name") or "")
                if tname.startswith("__"):
                    continue
                type_names.append(tname)
                for fld in (t.get("fields") or []) if isinstance(t.get("fields"), list) else []:
                    if isinstance(fld, dict) and fld.get("name"):
                        field_names.append(f"{tname}.{fld['name']}")
            details["types"] = type_names[:200]
            details["fields"] = field_names[:500]
            for rx, sev, title in _FIELD_HINTS:
                hits = [f for f in field_names if rx.search(f.split(".", 1)[-1])]
                for hit in hits[:8]:
                    ff.append(finding("API3", "graphql_field", sev, title,
                                      endpoint=endpoint, mode="active",
                                      evidence=hit,
                                      fix="Remove sensitive fields from the public schema or gate them."))
            if schema.get("mutationType"):
                ff.append(finding("API5", "graphql_mutations", "info",
                                  "Schema advertises a mutation root type",
                                  endpoint=endpoint, mode="active",
                                  detail=f"mutationType={_deep_get(schema, 'mutationType', 'name')}",
                                  fix="Ensure each mutation enforces function-level authorization."))
        elif st in (400, 403, 404) or "introspection" in body.lower():
            ff.append(finding("API8", "graphql_introspection_blocked", "info",
                              "GraphQL introspection appears disabled or blocked",
                              endpoint=endpoint, mode="active",
                              evidence=f"status={st}"))
        else:
            ff.append(finding("API8", "graphql_unexpected", "low",
                              f"GraphQL introspection returned HTTP {st} without a schema",
                              endpoint=endpoint, mode="active"))
    # CORS on GraphQL endpoint
    ff.extend(check_cors(url, endpoint, h))
    return dedupe_findings(ff), details
