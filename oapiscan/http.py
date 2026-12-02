from .common import *  # noqa: F401,F403
from .config import CONFIG



# ═══════════════════════════════════════════════════════════════
# HTTP ENGINE — timeouts, rate limiting, request budget
# ═══════════════════════════════════════════════════════════════

class BudgetExceeded(Exception):
    """Raised when a scan hits its configured request cap."""



class RateLimiter:
    """Simple thread-safe minimum-interval limiter with a request budget."""

    def __init__(self, delay: float = 0.25, budget: int = 400) -> None:
        self.delay = max(0.0, float(delay))
        self.budget = max(1, int(budget))
        self.used = 0
        self._last = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            if self.used >= self.budget:
                raise BudgetExceeded(f"request budget of {self.budget} reached")
            now = time.monotonic()
            wait = self._last + self.delay - now
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self.used += 1



LIMITER = RateLimiter(CONFIG["delay"], CONFIG["max_requests"])



def reset_limiter() -> None:
    global LIMITER
    LIMITER = RateLimiter(float(CONFIG["delay"]), int(CONFIG["max_requests"]))



class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # type: ignore[override]
        return None



def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx



def _describe_exc(e: BaseException) -> str:
    if isinstance(e, urllib.error.URLError):
        r = e.reason
        if isinstance(r, ssl.SSLCertVerificationError):
            return f"TLS certificate verification failed: {getattr(r, 'verify_message', r)}"
        if isinstance(r, ssl.SSLError):
            return f"TLS error: {r.reason or r}"
        if isinstance(r, socket.gaierror):
            return "DNS resolution failed (host not found)"
        if isinstance(r, (socket.timeout, TimeoutError)):
            return "connection timed out"
        if isinstance(r, ConnectionRefusedError):
            return "connection refused"
        return f"network error: {r}"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "read timed out"
    if isinstance(e, http.client.HTTPException):
        return f"malformed HTTP response: {e.__class__.__name__}"
    if isinstance(e, ConnectionResetError):
        return "connection reset by peer"
    if isinstance(e, ValueError):
        return f"invalid URL: {e}"
    return f"{e.__class__.__name__}: {e}"



def normalize_base(raw: str) -> str:
    u = (raw or "").strip().strip("'\"")
    if not u:
        raise ValueError("empty URL")
    if "://" not in u:
        u = "https://" + u
    p = urllib.parse.urlsplit(u)
    if p.scheme.lower() not in ("http", "https"):
        raise ValueError(f"unsupported scheme '{p.scheme}' (only http/https)")
    if not p.hostname:
        raise ValueError("URL has no host")
    _ = p.port  # raises ValueError on a bad port
    return urllib.parse.urlunsplit((p.scheme.lower(), p.netloc, p.path.rstrip("/"), p.query, ""))



def join_url(base: str, path: str) -> str:
    if re.match(r"^https?://", path, re.I):
        return path
    return base.rstrip("/") + "/" + path.lstrip("/")



def request(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
            body: Optional[bytes] = None, timeout: Optional[float] = None,
            allow_mutation: bool = False) -> Dict[str, Any]:
    """
    Send one HTTP request through the global rate limiter. Never raises:
    errors are returned in the 'error' key. Mutating verbs are refused unless
    allow_mutation (and the global setting) is set; DELETE is never sent.
    """
    method = method.upper()
    res: Dict[str, Any] = {"url": url, "method": method, "status": 0, "reason": "",
                           "headers": {}, "body": "", "size": 0, "truncated": False,
                           "elapsed": 0.0, "error": ""}
    if method in NEVER_METHODS:
        res["error"] = "refused: destructive method never sent"
        return res
    if method in MUTATING_METHODS and not (allow_mutation and CONFIG.get("allow_mutations")):
        res["error"] = "refused: mutating method requires --allow-mutations"
        return res
    if method not in SAFE_METHODS | MUTATING_METHODS | {"TRACE"}:
        res["error"] = f"refused: unsupported method {method}"
        return res
    try:
        LIMITER.acquire()
    except BudgetExceeded as e:
        res["error"] = str(e)
        return res
    hdrs = {"User-Agent": CONFIG["user_agent"], "Accept": "application/json, */*;q=0.5"}
    if headers:
        hdrs.update({k: v for k, v in headers.items() if v is not None})
    timeout = float(timeout if timeout is not None else CONFIG["timeout"])
    limit = int(CONFIG["body_limit"])
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        opener = urllib.request.build_opener(
            _NoRedirect(), urllib.request.HTTPSHandler(context=_ssl_context(CONFIG["verify_tls"])))
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as he:
            resp = he
        with resp:
            res["status"] = int(getattr(resp, "status", None) or resp.getcode() or 0)
            res["reason"] = str(getattr(resp, "reason", "") or "")
            res["headers"] = {k.lower(): v for k, v in resp.headers.items()} if resp.headers else {}
            data = b""
            if method != "HEAD":
                try:
                    data = resp.read(limit + 1)
                except (socket.timeout, TimeoutError, http.client.IncompleteRead, OSError):
                    data = b""
            if len(data) > limit:
                res["truncated"] = True
                data = data[:limit]
            res["size"] = len(data)
            cl = res["headers"].get("content-length", "")
            if cl.isdigit():
                res["size"] = max(res["size"], int(cl))
            res["body"] = data.decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001 — never crash on network issues
        res["error"] = _describe_exc(e)
    res["elapsed"] = round(time.monotonic() - t0, 3)
    return res



def body_hash(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()[:16]



def normalized_body(body: str) -> str:
    """Strip volatile tokens (timestamps, uuids, nonces) for comparison."""
    b = re.sub(r"\d{4}-\d{2}-\d{2}[T ][\d:.]+Z?", "<ts>", body or "")
    b = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", b, flags=re.I)
    b = re.sub(r"\b\d{10,13}\b", "<epoch>", b)
    return b.strip()



def similar(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if a.get("status") != b.get("status"):
        return False
    na, nb = normalized_body(a.get("body", "")), normalized_body(b.get("body", ""))
    if na == nb:
        return True
    la, lb = len(na), len(nb)
    if max(la, lb) == 0:
        return True
    return abs(la - lb) / max(la, lb) < 0.03 and na[:200] == nb[:200]
