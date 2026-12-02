from .common import *  # noqa: F401,F403
from .config import CONFIG
from .findings import _SEV_COLOR, risk_label, sev_label
from .ui import C, color, err, hint, info, ok, print_header, section, table, warn, wrap_print



# ═══════════════════════════════════════════════════════════════
# REPORT RENDERING & EXPORT
# ═══════════════════════════════════════════════════════════════

def render_inventory(report: Dict[str, Any]) -> None:
    inv = report.get("inventory") or {}
    section("Inventory")
    info(f"Title      : {inv.get('title') or '(none)'}")
    info(f"API ver    : {inv.get('api_version') or '(none)'}")
    info(f"Spec       : {inv.get('oas') or inv.get('source')}")
    info(f"Endpoints  : {inv.get('endpoint_count', 0)}")
    schemes = inv.get("security_schemes") or []
    info(f"Auth schemes: {', '.join(schemes) if schemes else '(none declared)'}")
    servers = inv.get("servers") or []
    if servers:
        info(f"Servers    : {servers[0]}")
        for s in servers[1:4]:
            print(f"               {color(s, C.DIM)}")



def render_endpoints(report: Dict[str, Any], limit: int = 40) -> None:
    eps = report.get("endpoints") or []
    if not eps:
        return
    section(f"Endpoints ({len(eps)})")
    rows = []
    for e in eps[:limit]:
        auth = "public" if e.get("public") else ("auth" if e.get("security") else "?")
        dep = "deprecated" if e.get("deprecated") else ""
        rows.append([
            color(e["method"], C.CYAN), e["path"][:48],
            color(auth, C.ORANGE if auth == "public" else C.GREEN),
            color(dep, C.YELLOW) if dep else "",
        ])
    table(["Method", "Path", "Auth", "Flags"], rows)
    if len(eps) > limit:
        hint(f"… {len(eps) - limit} more (see JSON / MD export)")



def render_findings(report: Dict[str, Any], show_info: bool = True,
                    max_detail: int = 200) -> None:
    ff = report.get("findings") or []
    section(f"Findings ({len(ff)})")
    if not ff:
        ok("No issues detected in this pass.")
        return
    for f in ff:
        if f["severity"] == "info" and not show_info:
            continue
        print()
        print(f"  {sev_label(f['severity'])}  {color(f['owasp'], C.MAGENTA)}  "
              f"{color(f['title'], C.WHITE + C.BOLD)}")
        if f.get("endpoint"):
            print(f"       {color('endpoint', C.DIM)}  {f['endpoint']}")
        if f.get("detail"):
            wrap_print(f["detail"], indent=7)
        if f.get("evidence"):
            wrap_print("evidence: " + f["evidence"], indent=7, clr=C.DIM)
        if f.get("fix"):
            wrap_print("fix: " + f["fix"], indent=7, clr=C.GREEN)
        print(f"       {color('mode=' + f.get('mode', 'passive') + '  check=' + f.get('check', ''), C.DIM)}")



def render_owasp_map(report: Dict[str, Any]) -> None:
    ff = report.get("findings") or []
    section("OWASP API Security Top 10 mapping")
    by: Dict[str, List[Dict[str, str]]] = {k: [] for k in OWASP_API}
    for f in ff:
        by.setdefault(f["owasp"], []).append(f)
    rows = []
    for key, (name, _fix) in OWASP_API.items():
        items = by.get(key) or []
        if not items:
            status = color("clean", C.GREEN)
        else:
            top = max(items, key=lambda x: _SEV_RANK.get(x["severity"], 0))
            status = color(f"{len(items)} finding(s)  top={top['severity']}",
                           _SEV_COLOR.get(top["severity"], C.WHITE))
        rows.append([color(key, C.MAGENTA), name[:42], status])
    table(["ID", "Category", "Status"], rows)



def render_summary(report: Dict[str, Any]) -> None:
    counts = report.get("counts") or {}
    score = int(report.get("risk_score") or 0)
    label, clr = risk_label(score)
    section("Risk summary")
    bar_w = 30
    filled = int(bar_w * score / 100)
    bar = "█" * filled + "░" * (bar_w - filled)
    print(f"  {color('Risk score', C.BOLD)}  {color(bar, clr)} "
          f"{color(f'{score}/100', clr)}  {color(label, clr + C.BOLD)}")
    print(f"  {color('Mode', C.DIM)}        {report.get('mode', 'passive')}")
    print(f"  {color('Requests', C.DIM)}    {report.get('requests_used', 0)}   "
          f"{color('Elapsed', C.DIM)} {report.get('elapsed', 0)}s")
    parts = [f"{color(str(counts.get(s, 0)), _SEV_COLOR[s])} {s}" for s in SEVERITIES
             if counts.get(s, 0)]
    if parts:
        print("  " + color("Counts", C.DIM) + "      " + "  ·  ".join(parts))
    else:
        ok("No findings.")



def render_report(report: Dict[str, Any], verbose: bool = True,
                  show_endpoints: bool = True) -> None:
    print_header(f"OApiScan Report — {report.get('inventory', {}).get('title', '')}")
    info(f"Generated : {report.get('timestamp')}")
    if report.get("base"):
        info(f"Base URL  : {report['base']}")
    render_inventory(report)
    if show_endpoints:
        render_endpoints(report)
    render_summary(report)
    render_owasp_map(report)
    if verbose:
        render_findings(report)
    gq = report.get("graphql") or {}
    if gq:
        section("GraphQL")
        info(f"URL           : {gq.get('url', '')}")
        info(f"Introspection : {'OPEN' if gq.get('introspection') else 'closed / unknown'}")
        if gq.get("types"):
            info(f"Types         : {len(gq['types'])} (showing up to 12)")
            wrap_print(", ".join(gq["types"][:12]), indent=7)



def report_to_txt(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    inv = report.get("inventory") or {}
    buf.write("=" * 70 + "\n")
    buf.write(f"OApiScan Report  v{__version__}\n")
    buf.write(f"Author: {__author__}  |  {__website__}\n")
    buf.write(f"Generated: {report.get('timestamp')}\n")
    buf.write(f"Mode: {report.get('mode')}  |  Risk: {report.get('risk_score')}/100 "
              f"({report.get('risk_label')})\n")
    buf.write("=" * 70 + "\n\n")
    buf.write(f"API: {inv.get('title')}  (oas={inv.get('oas')}, "
              f"endpoints={inv.get('endpoint_count')})\n")
    if report.get("base"):
        buf.write(f"Base: {report['base']}\n")
    buf.write(f"Servers: {', '.join(inv.get('servers') or [])}\n")
    buf.write(f"Auth schemes: {', '.join(inv.get('security_schemes') or []) or '(none)'}\n\n")
    buf.write("Endpoints\n" + "-" * 70 + "\n")
    for e in report.get("endpoints") or []:
        flag = " [DEPRECATED]" if e.get("deprecated") else ""
        auth = "public" if e.get("public") else "auth"
        buf.write(f"  {e['method']:<7} {e['path']:<50} {auth}{flag}\n")
    buf.write("\nOWASP API Top 10\n" + "-" * 70 + "\n")
    by: Dict[str, int] = {}
    for f in report.get("findings") or []:
        by[f["owasp"]] = by.get(f["owasp"], 0) + 1
    for key, (name, _) in OWASP_API.items():
        buf.write(f"  {key:<6} {name:<42} {by.get(key, 0)} finding(s)\n")
    buf.write("\nFindings\n" + "-" * 70 + "\n")
    counts = report.get("counts") or {}
    buf.write("  " + ", ".join(f"{s}={counts.get(s, 0)}" for s in SEVERITIES) + "\n\n")
    for f in report.get("findings") or []:
        buf.write(f"[{f['severity'].upper()}] {f['owasp']} — {f['title']}\n")
        if f.get("endpoint"):
            buf.write(f"    endpoint : {f['endpoint']}\n")
        if f.get("detail"):
            buf.write(f"    detail   : {f['detail']}\n")
        if f.get("evidence"):
            buf.write(f"    evidence : {f['evidence']}\n")
        if f.get("fix"):
            buf.write(f"    fix      : {f['fix']}\n")
        buf.write(f"    check    : {f.get('check')} ({f.get('mode')})\n\n")
    buf.write(f"\nRequests used: {report.get('requests_used', 0)}   "
              f"Elapsed: {report.get('elapsed', 0)}s\n")
    buf.write("AUTHORIZED TESTING ONLY — owlsec.org\n")
    return buf.getvalue()



def report_to_md(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    inv = report.get("inventory") or {}
    buf.write(f"# OApiScan Report\n\n")
    buf.write(f"**API:** {inv.get('title')}  \n")
    buf.write(f"**Spec:** {inv.get('oas')} · **Endpoints:** {inv.get('endpoint_count')}  \n")
    buf.write(f"**Mode:** {report.get('mode')} · **Risk:** "
              f"{report.get('risk_score')}/100 ({report.get('risk_label')})  \n")
    buf.write(f"**Generated:** {report.get('timestamp')}  \n\n")
    buf.write("> Authorized testing only. Default mode is passive.\n\n")
    buf.write("## Endpoints\n\n| Method | Path | Auth |\n|---|---|---|\n")
    for e in report.get("endpoints") or []:
        auth = "public" if e.get("public") else "auth"
        dep = " ~~deprecated~~" if e.get("deprecated") else ""
        buf.write(f"| `{e['method']}` | `{e['path']}`{dep} | {auth} |\n")
    buf.write("\n## OWASP API Top 10\n\n| ID | Category | Findings |\n|---|---|---|\n")
    by: Dict[str, int] = {}
    for f in report.get("findings") or []:
        by[f["owasp"]] = by.get(f["owasp"], 0) + 1
    for key, (name, _) in OWASP_API.items():
        buf.write(f"| {key} | {name} | {by.get(key, 0)} |\n")
    buf.write("\n## Findings\n\n")
    for f in report.get("findings") or []:
        buf.write(f"### [{f['severity'].upper()}] {f['title']}\n\n")
        buf.write(f"- **OWASP:** {f['owasp']} — {f.get('owasp_name')}\n")
        if f.get("endpoint"):
            buf.write(f"- **Endpoint:** `{f['endpoint']}`\n")
        if f.get("detail"):
            buf.write(f"- **Detail:** {f['detail']}\n")
        if f.get("evidence"):
            buf.write(f"- **Evidence:** `{f['evidence']}`\n")
        if f.get("fix"):
            buf.write(f"- **Remediation:** {f['fix']}\n")
        buf.write(f"- **Check:** `{f.get('check')}` ({f.get('mode')})\n\n")
    buf.write(f"\n---\n*OApiScan v{__version__} · {__website__}*\n")
    return buf.getvalue()



def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str, ensure_ascii=False)



def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "owasp", "owasp_name", "check", "title", "endpoint",
                "detail", "fix", "evidence", "mode"])
    for f in report.get("findings") or []:
        w.writerow([f.get("severity"), f.get("owasp"), f.get("owasp_name"),
                    f.get("check"), f.get("title"), f.get("endpoint"),
                    f.get("detail"), f.get("fix"), f.get("evidence"), f.get("mode")])
    return buf.getvalue()



def _safe_name(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", (label or "report"))[:60] or "report"


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)



def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False



def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")



def offer_export(report: Dict[str, Any], label: str = "") -> None:
    if not report:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oapiscan-{label or _safe_name((report.get('inventory') or {}).get('title', 'report'))}-{ts}"
    if fmt == "2":
        data, ext = report_to_md(report), ".md"
    elif fmt == "3":
        data, ext = report_to_json(report), ".json"
    elif fmt == "4":
        data, ext = report_to_csv(report), ".csv"
    else:
        data, ext = report_to_txt(report), ".txt"
    offer_save(data, base + ext, ask_first=False)
    offer_clipboard(data)



def remediation_for(owasp: str) -> str:
    return _REMEDIATION_SNIPPETS.get(owasp, OWASP_API.get(owasp, ("", "Follow OWASP API guidance."))[1])



def build_remediation_guide(report: Dict[str, Any]) -> str:
    """Assemble a focused remediation guide from the findings present."""
    buf = io.StringIO()
    buf.write(f"OApiScan Remediation Guide — {report.get('inventory', {}).get('title', '')}\n")
    buf.write(f"Generated: {report.get('timestamp')}  Risk: "
              f"{report.get('risk_score')}/100 ({report.get('risk_label')})\n")
    buf.write("=" * 70 + "\n\n")
    present = sorted({f["owasp"] for f in report.get("findings") or []
                      if f["severity"] in ("critical", "high", "medium")})
    if not present:
        buf.write("No critical/high/medium findings — maintain secure defaults.\n")
        return buf.getvalue()
    for key in present:
        name, default_fix = OWASP_API[key]
        buf.write(f"## {key} — {name}\n\n")
        buf.write(default_fix + "\n\n")
        snippet = _REMEDIATION_SNIPPETS.get(key, "")
        if snippet:
            buf.write(snippet + "\n")
        related = [f for f in report.get("findings") or [] if f["owasp"] == key][:8]
        if related:
            buf.write("Related findings:\n")
            for f in related:
                buf.write(f"  - [{f['severity']}] {f['title']}")
                if f.get("endpoint"):
                    buf.write(f"  ({f['endpoint']})")
                buf.write("\n")
            buf.write("\n")
    buf.write("\nAuthorized testing only — owlsec.org\n")
    return buf.getvalue()



def render_remediation(report: Dict[str, Any]) -> None:
    section("Remediation priorities")
    guide = build_remediation_guide(report)
    # print first ~40 lines to the terminal
    for i, ln in enumerate(guide.splitlines()):
        if i > 50:
            hint("… truncated — export the report for the full guide")
            break
        print("  " + ln)
