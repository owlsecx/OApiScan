from .common import *  # noqa: F401,F403
from .http import normalize_base
from .ui import info



def _deep_get(d: Any, *keys: str, default: Any = None) -> Any:
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur



def _resolve_ref(doc: Dict[str, Any], ref: str, stack: Optional[List[str]] = None) -> Any:
    """Resolve a local #/… $ref. Circular refs return {}."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    stack = list(stack or [])
    if ref in stack:
        return {}
    stack.append(ref)
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = urllib.parse.unquote(part.replace("~1", "/").replace("~0", "~"))
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return {}
    if isinstance(cur, dict) and "$ref" in cur:
        return _resolve_ref(doc, cur["$ref"], stack)
    return cur



def _deref(doc: Dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 12 or not isinstance(node, dict):
        return node
    if "$ref" in node and isinstance(node["$ref"], str):
        target = _resolve_ref(doc, node["$ref"])
        if isinstance(target, dict):
            merged = dict(target)
            for k, v in node.items():
                if k != "$ref":
                    merged[k] = v
            return _deref(doc, merged, depth + 1)
        return target
    return node



def _schema_props(doc: Dict[str, Any], schema: Any) -> List[str]:
    schema = _deref(doc, schema) if isinstance(schema, dict) else schema
    if not isinstance(schema, dict):
        return []
    props: List[str] = []
    if "properties" in schema and isinstance(schema["properties"], dict):
        props.extend(schema["properties"].keys())
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(key) or []:
            props.extend(_schema_props(doc, sub))
    return props



def _param_list(doc: Dict[str, Any], raw: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for p in raw:
        p = _deref(doc, p) if isinstance(p, dict) else p
        if not isinstance(p, dict) or not p.get("name"):
            continue
        out.append({
            "name": str(p["name"]),
            "in": str(p.get("in", "query")),
            "required": bool(p.get("required", p.get("in") == "path")),
            "type": str(_deep_get(p, "schema", "type") or p.get("type") or "string"),
            "description": str(p.get("description") or "")[:200],
            "sensitive": bool(_SENSITIVE_PARAM.search(str(p["name"]))),
            "id_like": bool(_ID_PARAM.search(str(p["name"]))),
        })
    return out



def _response_codes(doc: Dict[str, Any], responses: Any) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    if not isinstance(responses, dict):
        return out
    for code, resp in responses.items():
        resp = _deref(doc, resp) if isinstance(resp, dict) else resp
        if not isinstance(resp, dict):
            continue
        desc = str(resp.get("description") or "")
        schema = None
        if "schema" in resp:                       # OAS2
            schema = resp["schema"]
        elif "content" in resp and isinstance(resp["content"], dict):  # OAS3
            for _mt, media in resp["content"].items():
                if isinstance(media, dict) and "schema" in media:
                    schema = media["schema"]
                    break
        out[str(code)] = {
            "description": desc[:200],
            "props": _schema_props(doc, schema) if schema else [],
            "verbose": bool(re.search(r"(stack|trace|exception|debug|sql|internal)",
                                      desc, re.I)),
        }
    return out



def _security_names(sec: Any) -> List[str]:
    names: List[str] = []
    if not isinstance(sec, list):
        return names
    for item in sec:
        if isinstance(item, dict):
            names.extend(str(k) for k in item.keys())
        elif item is None or item == {}:
            names.append("(none)")
    return names



def _collect_servers(doc: Dict[str, Any], override: str = "") -> List[str]:
    if override:
        try:
            return [normalize_base(override)]
        except ValueError:
            return [override.rstrip("/")]
    servers: List[str] = []
    if isinstance(doc.get("servers"), list):                    # OAS3
        for s in doc["servers"]:
            if isinstance(s, dict) and s.get("url"):
                url = str(s["url"])
                # Expand simple {var} with default / enum
                vars_ = s.get("variables") if isinstance(s.get("variables"), dict) else {}
                for name, meta in vars_.items():
                    if not isinstance(meta, dict):
                        continue
                    repl = meta.get("default") or (meta.get("enum") or [""])[0]
                    url = url.replace("{" + name + "}", str(repl))
                servers.append(url.rstrip("/"))
    elif isinstance(doc.get("host"), str):                      # OAS2
        host = doc["host"]
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else ["https"]
        base = doc.get("basePath") or "/"
        for sch in schemes:
            servers.append(f"{sch}://{host}{base}".rstrip("/"))
    return servers or [""]



def parse_openapi(doc: Dict[str, Any], base_override: str = "") -> Dict[str, Any]:
    """
    Parse an OpenAPI 2.0 / 3.x document into a normalized inventory.
    Returns {info, version, servers, security_schemes, global_security, endpoints}.
    """
    if not isinstance(doc, dict):
        raise ValueError("OpenAPI document must be a JSON object")
    oas_ver = str(doc.get("openapi") or doc.get("swagger") or "")
    if not oas_ver:
        raise ValueError("not an OpenAPI/Swagger document (missing openapi/swagger field)")
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    schemes: Dict[str, Dict[str, Any]] = {}
    # OAS3 components.securitySchemes  /  OAS2 securityDefinitions
    raw_schemes = _deep_get(doc, "components", "securitySchemes", default=None)
    if not isinstance(raw_schemes, dict):
        raw_schemes = doc.get("securityDefinitions") if isinstance(
            doc.get("securityDefinitions"), dict) else {}
    for name, sch in raw_schemes.items():
        sch = _deref(doc, sch) if isinstance(sch, dict) else sch
        if not isinstance(sch, dict):
            continue
        schemes[str(name)] = {
            "type": str(sch.get("type") or ""),
            "scheme": str(sch.get("scheme") or ""),
            "in": str(sch.get("in") or ""),
            "name": str(sch.get("name") or ""),
            "flows": list((sch.get("flows") or sch.get("flow") or {})
                          if isinstance(sch.get("flows") or sch.get("flow"), dict)
                          else ([sch.get("flow")] if sch.get("flow") else [])),
            "bearerFormat": str(sch.get("bearerFormat") or ""),
        }

    global_sec = _security_names(doc.get("security"))
    servers = _collect_servers(doc, base_override)
    endpoints: List[Dict[str, Any]] = []
    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    for path, item in paths.items():
        item = _deref(doc, item) if isinstance(item, dict) else item
        if not isinstance(item, dict):
            continue
        path_params = _param_list(doc, item.get("parameters"))
        path_sec = _security_names(item.get("security")) if "security" in item else None
        for verb in _HTTP_VERBS:
            if verb not in item:
                continue
            op = _deref(doc, item[verb]) if isinstance(item[verb], dict) else item[verb]
            if not isinstance(op, dict):
                continue
            params = path_params + _param_list(doc, op.get("parameters"))
            # OAS3 requestBody
            rb_props: List[str] = []
            rb = op.get("requestBody")
            if isinstance(rb, dict):
                rb = _deref(doc, rb)
                content = rb.get("content") if isinstance(rb, dict) else None
                if isinstance(content, dict):
                    for media in content.values():
                        if isinstance(media, dict) and "schema" in media:
                            rb_props.extend(_schema_props(doc, media["schema"]))
            op_sec = (_security_names(op["security"]) if "security" in op
                      else (path_sec if path_sec is not None else global_sec))
            # empty security list `[]` OR explicit (none) ⇒ public
            public = (op_sec == [] or op_sec == ["(none)"] or
                      (not op_sec and not global_sec and not schemes))
            responses = _response_codes(doc, op.get("responses"))
            tags = [str(t) for t in (op.get("tags") or []) if isinstance(t, (str, int))]
            endpoints.append({
                "path": str(path),
                "method": verb.upper(),
                "operation_id": str(op.get("operationId") or ""),
                "summary": str(op.get("summary") or op.get("description") or "")[:160],
                "deprecated": bool(op.get("deprecated")),
                "tags": tags,
                "parameters": params,
                "body_props": rb_props,
                "security": op_sec,
                "public": public,
                "responses": responses,
                "produces": list(op.get("produces") or doc.get("produces") or []),
                "consumes": list(op.get("consumes") or doc.get("consumes") or []),
                "servers": servers,
            })
    return {
        "info": {
            "title": str(info.get("title") or "Untitled API"),
            "version": str(info.get("version") or ""),
            "description": str(info.get("description") or "")[:400],
            "oas": oas_ver,
            "contact": str(_deep_get(info, "contact", "email") or
                           _deep_get(info, "contact", "name") or ""),
        },
        "servers": servers,
        "security_schemes": schemes,
        "global_security": global_sec,
        "endpoints": endpoints,
        "source": "openapi",
    }



def load_spec_file(path: str, base_override: str = "") -> Dict[str, Any]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"spec not found: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    # strip UTF-8 BOM
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"invalid JSON in {p}: {e}") from e
    return parse_openapi(doc, base_override)



def load_endpoint_list(path: str, base: str = "") -> Dict[str, Any]:
    """Load a plain endpoint list: 'GET /users/{id}' or full URLs, one per line."""
    p = Path(path).expanduser()
    text = p.read_text(encoding="utf-8", errors="replace")
    endpoints: List[Dict[str, Any]] = []
    servers = []
    if base:
        try:
            servers = [normalize_base(base)]
        except ValueError:
            servers = [base.rstrip("/")]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # CSV first column
        if "," in line and "://" not in line.split(",")[0]:
            line = line.split(",", 1)[0].strip()
        m = _ENDPOINT_LINE.match(line)
        if not m:
            # bare path
            if line.startswith("/") or line.startswith("http"):
                method, path = "GET", line
            else:
                continue
        else:
            method = (m.group("method") or "GET").upper()
            path = m.group("path")
        # extract {param} placeholders
        params = [{"name": n, "in": "path", "required": True, "type": "string",
                   "description": "", "sensitive": bool(_SENSITIVE_PARAM.search(n)),
                   "id_like": bool(_ID_PARAM.search(n))}
                  for n in re.findall(r"\{([^}/]+)\}", path)]
        endpoints.append({
            "path": path if path.startswith("/") else urllib.parse.urlsplit(path).path or "/",
            "method": method,
            "operation_id": "",
            "summary": "",
            "deprecated": False,
            "tags": [],
            "parameters": params,
            "body_props": [],
            "security": [],
            "public": True,          # unknown → assume public for passive flags
            "responses": {},
            "produces": [],
            "consumes": [],
            "servers": servers,
            "full_url": path if path.startswith("http") else "",
        })
    return {
        "info": {"title": p.name, "version": "", "description": "endpoint list",
                 "oas": "list", "contact": ""},
        "servers": servers,
        "security_schemes": {},
        "global_security": [],
        "endpoints": endpoints,
        "source": "list",
    }



def inventory_from_url_list(urls: List[str]) -> Dict[str, Any]:
    eps = []
    for u in urls:
        u = u.strip()
        if not u or u.startswith("#"):
            continue
        try:
            nu = normalize_base(u) if "://" in u or u.startswith("//") else u
        except ValueError:
            nu = u
        parts = urllib.parse.urlsplit(nu if "://" in nu else "https://x" + (nu if nu.startswith("/") else "/" + nu))
        eps.append({
            "path": parts.path or "/", "method": "GET", "operation_id": "",
            "summary": "", "deprecated": False, "tags": [], "parameters": [],
            "body_props": [], "security": [], "public": True, "responses": {},
            "produces": [], "consumes": [], "servers": [],
            "full_url": nu if "://" in nu else "",
        })
    return {
        "info": {"title": "URL list", "version": "", "description": "", "oas": "urls",
                 "contact": ""},
        "servers": [], "security_schemes": {}, "global_security": [],
        "endpoints": eps, "source": "urls",
    }



def _ep_label(ep: Dict[str, Any]) -> str:
    return f"{ep['method']} {ep['path']}"
