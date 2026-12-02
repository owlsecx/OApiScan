from .common import *  # noqa: F401,F403
from .ui import C, color



_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}



def finding(owasp: str, check: str, severity: str, title: str, endpoint: str = "",
            detail: str = "", fix: str = "", evidence: str = "",
            mode: str = "passive") -> Dict[str, str]:
    if severity not in _SEV_RANK:
        severity = "info"
    if owasp not in OWASP_API:
        owasp = "API8"
    return {
        "owasp": owasp, "owasp_name": OWASP_API[owasp][0], "check": check,
        "severity": severity, "title": title, "endpoint": endpoint,
        "detail": detail, "fix": fix or OWASP_API[owasp][1],
        "evidence": evidence[:400] if evidence else "", "mode": mode,
    }



def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))



def sort_findings(ff: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(ff, key=lambda f: (-_SEV_RANK.get(f["severity"], 0),
                                     int(f["owasp"][3:] or 0), f["endpoint"], f["check"]))



def dedupe_findings(ff: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: set = set()
    out: List[Dict[str, str]] = []
    for f in ff:
        if f["check"] in _HOST_SCOPED_CHECKS:
            key = (f["check"], f["title"])
        else:
            key = (f["check"], f["endpoint"], f["title"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out



def severity_counts(ff: List[Dict[str, str]]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in ff:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts



def risk_score(ff: List[Dict[str, str]]) -> int:
    """0 (clean) … 100 (very risky). Diminishing returns per severity."""
    total = 0.0
    counts = severity_counts(ff)
    for sev, n in counts.items():
        w = _SEV_WEIGHT.get(sev, 0)
        for i in range(n):
            total += w / (1 + i * 0.5)
    return int(min(100, round(total)))



def risk_label(score: int) -> Tuple[str, str]:
    if score >= 70:
        return "CRITICAL", C.RED + C.BOLD
    if score >= 45:
        return "HIGH", C.RED
    if score >= 20:
        return "MEDIUM", C.ORANGE
    if score > 0:
        return "LOW", C.YELLOW
    return "MINIMAL", C.GREEN
