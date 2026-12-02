from .common import *  # noqa: F401,F403
from .audit import run_audit
from .config import CONFIG, save_config
from .http import BudgetExceeded, reset_limiter
from .openapi import inventory_from_url_list, load_endpoint_list, load_spec_file
from .render import offer_clipboard, offer_export, render_endpoints, render_inventory, render_report, report_to_csv, report_to_json, report_to_md, report_to_txt
from .ui import C, ask, banner, clear, color, confirm, err, info, ok, pause, print_header, section, stamp, terminal_width, warn, wrap_print



def _remember(rep: Dict[str, Any], inv: Optional[Dict[str, Any]] = None) -> None:
    global _LAST_REPORT, _LAST_INV
    _LAST_REPORT = rep
    if inv is not None:
        _LAST_INV = inv



def _ask_spec() -> Optional[Dict[str, Any]]:
    print()
    print(f"  {color('[1]', C.GREEN)}  OpenAPI / Swagger JSON file")
    print(f"  {color('[2]', C.GREEN)}  Plain endpoint list")
    print(f"  {color('[3]', C.GREEN)}  Re-use last inventory")
    ch = ask("Source", "1")
    if ch == "3":
        if not _LAST_INV:
            err("No inventory loaded yet."); return None
        return _LAST_INV
    path = ask("File path")
    if not path:
        err("No path given."); return None
    base = ask("Base URL (optional, overrides servers)")
    try:
        if ch == "2":
            inv = load_endpoint_list(path, base)
        else:
            inv = load_spec_file(path, base)
    except (OSError, ValueError) as e:
        err(str(e)); return None
    ok(f"Loaded {len(inv.get('endpoints') or [])} endpoints "
       f"from {inv.get('info', {}).get('title', path)}")
    return inv



def _ask_auth() -> Tuple[str, List[str]]:
    token = ask("Bearer token / 'Header: value' (optional)")
    extra: List[str] = []
    while True:
        h = ask("Extra header 'Name: value' (empty to stop)")
        if not h:
            break
        if ":" not in h:
            warn("Expected 'Name: value'"); continue
        extra.append(h)
    return token, extra



def _run_and_show(inv: Dict[str, Any], base: str = "", token: str = "",
                  extra: Optional[List[str]] = None, active: bool = False,
                  do_cors: bool = False, do_rate: bool = False,
                  graphql_url: str = "") -> Dict[str, Any]:
    if active or do_cors or do_rate or graphql_url:
        warn("ACTIVE mode — only continue if you are AUTHORIZED to test this API.")
        if not confirm("I have authorization to test this target", default=False):
            info("Cancelled — staying passive.")
            active = do_cors = do_rate = False
            graphql_url = ""
    info("Scanning…")
    rep = run_audit(inv, base=base, token=token, extra_headers=extra,
                    active=active, do_cors=do_cors, do_rate=do_rate,
                    graphql_url=graphql_url, progress=True)
    _remember(rep, inv)
    clear(); banner()
    render_report(rep)
    offer_export(rep)
    return rep



def module_passive() -> None:
    print_header("Passive Spec Audit")
    inv = _ask_spec()
    if not inv:
        return
    base = ask("Base URL (optional)")
    _run_and_show(inv, base=base, active=False)



def module_active() -> None:
    print_header("Active API Checks (authorized only)")
    warn("Sends benign GET/HEAD/OPTIONS probes with timeouts and rate limiting.")
    warn("Mutating verbs require Settings → allow_mutations (still no DELETE).")
    inv = _ask_spec()
    if not inv:
        return
    base = ask("Base URL (required if spec has no servers)")
    if not base and not (inv.get("servers") or [""])[0]:
        err("A base URL is required for active checks."); return
    token, extra = _ask_auth()
    do_cors = confirm("Include CORS probes", default=True)
    do_rate = confirm("Include rate-limit burst probe", default=False)
    _run_and_show(inv, base=base, token=token, extra=extra,
                  active=True, do_cors=do_cors, do_rate=do_rate)



def module_auth() -> None:
    print_header("Authentication Tester")
    inv = _ask_spec()
    if not inv:
        return
    base = ask("Base URL")
    token, extra = _ask_auth()
    if not token and not extra:
        err("Provide a token or header to compare authenticated vs anonymous."); return
    _run_and_show(inv, base=base, token=token, extra=extra, active=True, do_cors=False)



def module_graphql() -> None:
    print_header("GraphQL Introspection Auditor")
    url = ask("GraphQL HTTP endpoint URL")
    if not url:
        err("No URL."); return
    token, extra = _ask_auth()
    # Minimal inventory so the report still renders nicely
    inv = inventory_from_url_list([url])
    inv["info"]["title"] = "GraphQL"
    inv["info"]["oas"] = "graphql"
    _run_and_show(inv, base="", token=token, extra=extra,
                  active=False, graphql_url=url)



def module_cors() -> None:
    print_header("CORS Misconfiguration Probe")
    inv = _ask_spec()
    if not inv:
        return
    base = ask("Base URL")
    token, extra = _ask_auth()
    _run_and_show(inv, base=base, token=token, extra=extra,
                  active=False, do_cors=True)



def module_rate() -> None:
    print_header("Rate-Limit Probe")
    warn(f"Sends a polite burst of {CONFIG.get('rate_burst', 15)} GET requests.")
    inv = _ask_spec()
    if not inv:
        return
    base = ask("Base URL")
    token, extra = _ask_auth()
    _run_and_show(inv, base=base, token=token, extra=extra,
                  active=False, do_rate=True)



def module_endpoints() -> None:
    print_header("List Endpoints")
    inv = _ask_spec()
    if not inv:
        return
    _remember({"inventory": {"title": inv["info"]["title"],
                             "api_version": inv["info"].get("version", ""),
                             "oas": inv["info"].get("oas", ""),
                             "source": inv.get("source", ""),
                             "servers": inv.get("servers", []),
                             "endpoint_count": len(inv.get("endpoints") or []),
                             "security_schemes": list((inv.get("security_schemes") or {}).keys())},
               "endpoints": [{"method": e["method"], "path": e["path"],
                              "deprecated": e.get("deprecated"), "public": e.get("public"),
                              "security": e.get("security"), "operation_id": e.get("operation_id"),
                              "summary": e.get("summary")}
                             for e in inv.get("endpoints") or []],
               "findings": [], "counts": {}, "risk_score": 0, "risk_label": "MINIMAL",
               "timestamp": stamp(), "mode": "list"}, inv)
    render_inventory(_LAST_REPORT)  # type: ignore[arg-type]
    render_endpoints(_LAST_REPORT, limit=200)  # type: ignore[arg-type]
    schemes = inv.get("security_schemes") or {}
    if schemes:
        section("Security schemes")
        for n, s in schemes.items():
            print(f"  │ {color(n, C.CYAN):<24} type={s.get('type')} "
                  f"scheme={s.get('scheme')} in={s.get('in')} name={s.get('name')}")



def module_export_last() -> None:
    print_header("Export Last Report")
    if not _LAST_REPORT:
        err("No report in memory — run an audit first."); return
    offer_export(_LAST_REPORT)
    offer_clipboard(report_to_txt(_LAST_REPORT))



def module_settings() -> None:
    print_header("Settings")
    cfg = dict(CONFIG)
    print()
    info(f"Config file: {_CONFIG_FILE}")
    print()
    keys = [
        ("timeout", "Request timeout (seconds)"),
        ("delay", "Delay between requests (seconds)"),
        ("max_requests", "Max requests per scan"),
        ("max_endpoints", "Max endpoints actively tested"),
        ("rate_burst", "Rate-limit probe burst size"),
        ("body_limit", "Max response bytes read"),
        ("large_response", "Large-response threshold (bytes)"),
        ("verify_tls", "Verify TLS certificates (true/false)"),
        ("allow_mutations", "Allow benign PUT/PATCH (true/false; DELETE never)"),
        ("graphql_introspection", "Run GraphQL introspection (true/false)"),
        ("user_agent", "User-Agent string"),
        ("save_dir", "Default save directory"),
        ("clipboard", "Offer clipboard copy (true/false)"),
    ]
    for i, (k, desc) in enumerate(keys, 1):
        print(f"  {color(f'[{i}]', C.GREEN)}  {desc:<48} {color(str(cfg[k]), C.CYAN)}")
    print()
    ch = ask("Number to edit (empty = save & return)")
    if not ch:
        if save_config(cfg):
            CONFIG.clear(); CONFIG.update(cfg)
            reset_limiter()
            ok("Settings saved.")
        return
    try:
        idx = int(ch) - 1
        if not 0 <= idx < len(keys):
            raise ValueError
    except ValueError:
        err("Invalid selection."); return
    k, desc = keys[idx]
    cur = cfg[k]
    new = ask(desc, str(cur))
    try:
        if isinstance(cur, bool):
            cfg[k] = new.strip().lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(cur, int):
            cfg[k] = int(new)
        elif isinstance(cur, float):
            cfg[k] = float(new)
        else:
            cfg[k] = new
    except ValueError:
        err("Invalid value."); return
    if save_config(cfg):
        CONFIG.clear(); CONFIG.update(cfg)
        reset_limiter()
        ok(f"Updated {k} = {cfg[k]}")



def module_about() -> None:
    print_header("About OApiScan")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Authorized use")
    wrap_print(
        "OApiScan is a professional API security auditor for OWASP API Top 10 style "
        "reviews. Default mode is PASSIVE (spec-only). Active probes are opt-in, "
        "GET/HEAD/OPTIONS focused, rate-limited, and never send DELETE. Only test "
        "APIs you own or have written permission to assess.",
        indent=4, clr=C.ORANGE)
    print()
    section("Capabilities")
    for line in (
        "OpenAPI 2.0 / 3.x JSON parser (own implementation)",
        "Plain endpoint-list & URL inventory loader",
        "Passive audit — auth, verbs, deprecated, sensitive params, mass-assignment",
        "Active checks — method tamper, missing auth, BOLA hint, CORS, headers, CT",
        "Auth tester — with vs without token comparison",
        "GraphQL introspection detection & field-level hints",
        "Polite rate-limit burst probe",
        "OWASP API Security Top 10 (2023) mapping + remediation",
        "Export TXT / Markdown / JSON / CSV · clipboard",
    ):
        print(f"  {color('•', C.CYAN)} {line}")
    print()
    section("OWASP API Top 10 (2023)")
    for key, (name, _) in OWASP_API.items():
        print(f"  {color(key, C.MAGENTA)}  {name}")



# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Passive Spec Audit",  "OpenAPI / list → findings, no network"),
    ("2",  C.GREEN,   "Active API Checks",   "benign probes (authorized only)"),
    ("3",  C.CYAN,    "Auth Tester",         "with vs without token comparison"),
    ("4",  C.CYAN,    "GraphQL Auditor",     "introspection & field-level hints"),
    ("5",  C.CYAN,    "CORS Probe",          "reflected Origin / ACAO *"),
    ("6",  C.CYAN,    "Rate-Limit Probe",    "small burst → expect 429"),
    ("7",  C.MAGENTA, "List Endpoints",      "paths, methods, auth, schemes"),
    ("8",  C.MAGENTA, "Export Last Report",  "TXT / MD / JSON / CSV"),
    ("S",  C.YELLOW,  "Settings",            "timeout, delay, mutations, UA …"),
    ("A",  C.YELLOW,  "About",               "version & authorized-use notice"),
    ("X",  C.RED,     "Exit",                ""),
]



_DISPATCH = {
    "1": module_passive,
    "2": module_active,
    "3": module_auth,
    "4": module_graphql,
    "5": module_cors,
    "6": module_rate,
    "7": module_endpoints,
    "8": module_export_last,
    "S": module_settings,
    "A": module_about,
}



def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}"
                  f"{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:  # noqa: BLE001 — keep menu alive
                err(f"Unexpected error: {e}")
                if os.environ.get("OAPISCAN_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)



def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0



def _format_report(report: Dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return report_to_json(report)
    if fmt == "csv":
        return report_to_csv(report)
    if fmt in ("md", "markdown"):
        return report_to_md(report)
    return report_to_txt(report)



def _fail_on_hit(report: Dict[str, Any], threshold: str) -> bool:
    thr = (threshold or "").strip().lower()
    if thr not in _SEV_RANK:
        return False
    need = _SEV_RANK[thr]
    return any(_SEV_RANK.get(f["severity"], 0) >= need for f in report.get("findings") or [])



def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OApiScan", epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=("OApiScan — REST / GraphQL API security auditor "
                     "(OpenAPI-driven, authorized testing only)"))
    src = parser.add_argument_group("target")
    src.add_argument("--spec", metavar="FILE", help="OpenAPI 2.0 / 3.x JSON specification")
    src.add_argument("--endpoints", metavar="FILE",
                     help="plain endpoint list (METHOD /path or URL per line)")
    src.add_argument("--url", metavar="BASE", help="base URL (overrides spec servers)")
    src.add_argument("--graphql", metavar="URL", help="GraphQL HTTP endpoint to audit")

    auth = parser.add_argument_group("authentication")
    auth.add_argument("--token", help="Bearer token, or 'Header: value'")
    auth.add_argument("--header", action="append", default=[],
                      help="extra request header 'Name: value' (repeatable)")

    mode = parser.add_argument_group("scan mode")
    mode.add_argument("--active", action="store_true",
                      help="enable active benign checks (authorized only)")
    mode.add_argument("--cors", action="store_true", help="run CORS Origin probes")
    mode.add_argument("--rate", action="store_true", help="run rate-limit burst probe")
    mode.add_argument("--allow-mutations", action="store_true",
                      help="allow benign PUT/PATCH during method-tamper (DELETE never)")
    mode.add_argument("--no-graphql-introspection", action="store_true",
                      help="skip GraphQL introspection query")

    out = parser.add_argument_group("output")
    out.add_argument("--json", action="store_true", help="output JSON (alias for --format json)")
    out.add_argument("--format", choices=["txt", "md", "markdown", "json", "csv"],
                     help="report format")
    out.add_argument("-o", "--output", help="write report to file")
    out.add_argument("--fail-on", metavar="SEV",
                     choices=["critical", "high", "medium", "low", "info"],
                     help="exit 2 if any finding at this severity or higher")
    out.add_argument("-q", "--quiet", action="store_true", help="hide info findings / endpoints")
    out.add_argument("--list", action="store_true", help="list endpoints and exit")

    eng = parser.add_argument_group("engine")
    eng.add_argument("--timeout", type=float, help="request timeout in seconds")
    eng.add_argument("--delay", type=float, help="delay between requests in seconds")
    eng.add_argument("--burst", type=int, help="rate-limit probe burst size")
    eng.add_argument("-k", "--insecure", action="store_true",
                     help="do not verify TLS certificates")
    eng.add_argument("-A", "--user-agent", help="custom User-Agent")
    eng.add_argument("--max-endpoints", type=int, help="cap of endpoints for active tests")
    parser.add_argument("--version", action="version",
                        version=f"OApiScan {__version__} — {__edition__}")
    args = parser.parse_args(argv)

    # apply engine overrides
    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 300:
            parser.error("--timeout must be between 0.5 and 300")
        CONFIG["timeout"] = float(args.timeout)
    if args.delay is not None:
        if not 0.0 <= args.delay <= 30:
            parser.error("--delay must be between 0 and 30")
        CONFIG["delay"] = float(args.delay)
    if args.burst is not None:
        CONFIG["rate_burst"] = max(3, min(40, int(args.burst)))
    if args.max_endpoints is not None:
        CONFIG["max_endpoints"] = max(1, min(2000, int(args.max_endpoints)))
    if args.insecure:
        CONFIG["verify_tls"] = False
    if args.user_agent:
        CONFIG["user_agent"] = args.user_agent
    if args.allow_mutations:
        CONFIG["allow_mutations"] = True
    if args.no_graphql_introspection:
        CONFIG["graphql_introspection"] = False
    reset_limiter()

    fmt = "json" if args.json else (args.format or "txt")
    if fmt == "markdown":
        fmt = "md"

    if not args.spec and not args.endpoints and not args.graphql:
        parser.print_help()
        return 0

    inv: Optional[Dict[str, Any]] = None
    try:
        if args.spec:
            inv = load_spec_file(args.spec, args.url or "")
        elif args.endpoints:
            inv = load_endpoint_list(args.endpoints, args.url or "")
        elif args.graphql:
            inv = inventory_from_url_list([args.graphql])
            inv["info"]["title"] = "GraphQL"
            inv["info"]["oas"] = "graphql"
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1

    assert inv is not None

    if args.list:
        # lightweight listing
        rows = []
        for e in inv.get("endpoints") or []:
            auth = "public" if e.get("public") else ("auth" if e.get("security") else "?")
            rows.append(f"{e['method']:<7} {e['path']:<60} {auth}")
        text = "\n".join(rows) + "\n"
        if fmt == "json":
            text = json.dumps({
                "title": inv["info"].get("title"),
                "oas": inv["info"].get("oas"),
                "servers": inv.get("servers"),
                "security_schemes": inv.get("security_schemes"),
                "endpoints": [{"method": e["method"], "path": e["path"],
                               "public": e.get("public"), "security": e.get("security"),
                               "deprecated": e.get("deprecated"),
                               "operation_id": e.get("operation_id")}
                              for e in inv.get("endpoints") or []],
            }, indent=2)
        return _emit(text, args.output)

    # Active-mode safety banner on stderr
    if args.active or args.cors or args.rate or args.graphql:
        print("[!] ACTIVE / NETWORK mode — authorized testing only.", file=sys.stderr)

    try:
        report = run_audit(
            inv,
            base=args.url or "",
            token=args.token or "",
            extra_headers=args.header,
            active=bool(args.active),
            do_cors=bool(args.cors) or bool(args.active),
            do_rate=bool(args.rate),
            rate_burst=args.burst,
            graphql_url=args.graphql or "",
            progress=sys.stderr.isatty() and not args.json and fmt == "txt" and not args.output,
        )
    except BudgetExceeded as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] scan failed: {e}", file=sys.stderr)
        if os.environ.get("OAPISCAN_DEBUG"):
            traceback.print_exc()
        return 1

    rc = 0
    if args.output or fmt != "txt":
        rc = _emit(_format_report(report, fmt), args.output)
    else:
        # human-readable to stdout
        render_report(report, verbose=not args.quiet, show_endpoints=not args.quiet)

    if args.fail_on and _fail_on_hit(report, args.fail_on):
        print(f"[FAIL] findings at or above severity '{args.fail_on}'", file=sys.stderr)
        return 2
    return rc



# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except Exception as e:  # noqa: BLE001
            print(f"[ERROR] {e}", file=sys.stderr)
            if os.environ.get("OAPISCAN_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:  # noqa: BLE001
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
