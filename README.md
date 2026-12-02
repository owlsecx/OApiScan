<h1 align="center">🦉 OApiScan</h1>

<p align="center"><b>REST / GraphQL API Security Auditor</b><br/>
OpenAPI-driven · OWASP API Top 10 · passive & active · SARIF-ready</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OApiScan/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only APIs you own or are authorised to assess. Passive mode never touches the network; active probes must stay authorised. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OApiScan is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OApiScan is an OpenAPI-first REST/GraphQL API security auditor written in pure Python. Feed it a spec or endpoint list and it inventories the API, then runs OWASP API Top-10 style checks (authz, BOLA hints, headers, CORS, method tamper, enumeration, rate-limit behaviour, GraphQL introspection). Passive mode is offline from the spec; active mode adds benign rate-limited probes. Findings grade and export to txt/md/json/csv with --fail-on for CI.

---

## 💭 Why I built this

API reviews kept starting from a half-complete OpenAPI file and a pile of curl notes. I wanted one offline-capable auditor that builds the inventory from the spec, maps OWASP API Top 10, and only probes when I say so. That is OApiScan.

— Khaled.s.Haddad

---

## ✨ Features

- **OpenAPI 2.0 / 3.x** inventory and passive offline audit
- **OWASP API Top 10** style checks with grading
- **Active benign probes** (optional, rate-limited, authorised only)
- **GraphQL** introspection and field exposure checks
- txt / md / json / csv export and `--fail-on` for CI

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OApiScan` from the
[v1.0 release](https://github.com/owlsecx/OApiScan/releases/tag/v1.0):

```bash
chmod +x OApiScan
./OApiScan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OApiScan.git
cd OApiScan
python3 OApiScan --help
# or:
python3 -m oapiscan --help
```

---

## 🚀 Usage

```bash
# passive audit from a spec — no network
python3 OApiScan --spec openapi.json

# list endpoint inventory
python3 OApiScan --spec openapi.json --list

# CI-friendly JSON, fail on HIGH+
python3 OApiScan --spec openapi.json --format json --fail-on high -o report.json

# active checks against an authorised target
python3 OApiScan --spec openapi.json --url https://api.example.com --token "$TOK" --active
```

Run `OApiScan` with no flags for the interactive menu where available. `--help` lists every flag.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OApiScan
oapiscan/
oapiscan/__init__.py
oapiscan/audit.py
oapiscan/checks.py
oapiscan/cli.py
oapiscan/common.py
oapiscan/config.py
oapiscan/findings.py
oapiscan/graphql.py
oapiscan/http.py
oapiscan/openapi.py
oapiscan/render.py
oapiscan/ui.py
```

---

## 🔍 Transparency

OApiScan is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Python standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OApiScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OApiScan is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
