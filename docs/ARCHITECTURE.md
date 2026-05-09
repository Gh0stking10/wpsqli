# Architecture

## Package layout

```
wpsqli/
├── __main__.py              # `python -m wpsqli` entrypoint
├── cli.py                   # Click router — 23 subcommands
├── targets/
│   ├── fingerprint.py       # WP version/theme/plugin/REST detection
│   ├── enumerator.py        # Deep user/plugin/theme enumeration
│   └── vectors.py           # Catalogue of WP injection entry points
├── payloads/
│   ├── base.py              # Payload + PayloadSet dataclasses
│   ├── union.py             # UNION-based generators
│   ├── boolean.py           # Boolean blind generators
│   ├── time_based.py        # Time blind generators
│   ├── error_based.py       # Error-based generators
│   ├── stacked.py           # Stacked-query generators
│   └── tamper.py            # 7 WAF evasion mutators
├── engines/
│   ├── detector.py          # Concurrent vuln scanner
│   ├── exploiter.py         # Per-technique data extraction (UNION/BOOLEAN/TIME/ERROR)
│   ├── extractor.py         # WP-aware SQL queries
│   └── waf_tester.py        # Tamper combination tester
├── post_exploit/
│   ├── hash_export.py       # phpass/bcrypt → hashcat/john format
│   ├── shell_drop.py        # INTO OUTFILE webshell builder
│   └── session_harvester.py # wp_usermeta session_token parser
├── reports/
│   └── writer.py            # JSON / HTML / MD output
├── gui/                     # Flask web dashboard wrapping `pwn`
│   ├── app.py               # Routes + run-state tracking
│   ├── templates/
│   │   ├── dashboard.html   # Form + run history
│   │   ├── run.html         # Live phase progress + log + artifacts + report iframe
│   │   └── report.html      # Renders REPORT.md as HTML
│   └── static/style.css     # Dark theme
├── utils/
│   ├── session.py           # Configured requests.Session factory
│   ├── auth.py              # WP login + nonce scraper
│   ├── wordlist.py          # Tagged wordlist loader/filter
│   └── logger.py            # Rich logging
└── wordlists/
    └── sqli_payloads.txt    # 300+ tagged payloads
```

## Command → Module Mapping

All 23 subcommands and which modules they touch:

| Group | Command | Modules touched |
|---|---|---|
| Recon | `scan` | targets/fingerprint |
| Recon | `enum` | targets/enumerator |
| Recon | `fingerprint` | targets/{fingerprint, enumerator} |
| Detection | `detect` | engines/detector + payloads/\* + targets/vectors |
| Detection | `fuzz` | utils/wordlist + engines/detector |
| Detection | `tamper-test` | engines/waf_tester + payloads/tamper |
| Exploitation | `exploit` | engines/exploiter + payloads/\* |
| Exploitation | `dump` | engines/exploiter + extractor |
| Exploitation | `dbs` / `tables` / `columns` | engines/exploiter (information_schema queries) |
| Post-exploit | `shell` | post_exploit/shell_drop + engines/exploiter |
| Post-exploit | `hashes` | post_exploit/hash_export |
| Post-exploit | `sessions` | post_exploit/session_harvester + engines/exploiter |
| Post-exploit | `file-read` | engines/exploiter (LOAD_FILE) |
| Auth | `auth-login` | utils/auth |
| Workflow | `pipeline` | scan + enum + detect-all + auto-exploit (orchestrator) |
| Workflow | **`pwn`** | scan + enum + detect + exploit on a focused URL + playbook + auto-report |
| Workflow | **`gui`** | gui/app.py — boots Flask dashboard wrapping `pwn` |
| Workflow | `replay` | engines/detector + reports/writer |
| Workflow | `report` | reports/writer |
| Wordlist | `wordlist` | utils/wordlist |

## Data Flow

```
   user CLI args
        │
        ▼
   cli.py (Click router)
        │
        ├──► targets/fingerprint.py ─┐
        ├──► targets/enumerator.py ──┤
        │                            ▼
        ├──► engines/detector.py ◄── targets/vectors.py
        │           │                ▲
        │           └─── payloads/* ─┤
        │                            │
        │                  utils/wordlist.py
        │
        ├──► engines/exploiter.py ◄── engines/extractor.py
        │           │
        │           └─── payloads/*
        │
        ├──► engines/waf_tester.py ◄── payloads/tamper.py
        │
        ├──► post_exploit/{shell_drop,hash_export,session_harvester}
        │
        ├──► utils/auth.py
        │
        ├──► reports/writer.py ──► .json / .html / .md
        │
        └──► gui/app.py (Flask) ──► subprocess(wpsqli pwn) ──► artifact dir
                    ▲
                    └── browser polls /run/<id>/status every 1.5s
```

## The two workflow commands

| | `pipeline` | `pwn` |
|---|---|---|
| Vector scope | `--all` predefined WP vectors | Targeted: respects whatever URL/param the user passes |
| Exploit path | `Exploiter.run(custom_query=…)` | `Exploiter.run(dump_table=…, columns=…)` |
| Output | `pipeline.json` only | `scan.json`, `enum.json`, `detect.json`, `exploit_<table>.json`, `playbook.json`, auto-rendered `REPORT.md` |
| Phase tracking | implicit in the JSON blob | per-phase: `ok`, `duration_s`, `summary`, `artifact` |
| Best for | "Sweep an unknown WP for any reachable injection" | "I know what to attack — run the chain end-to-end and write me a report" |

## The GUI

`wpsqli gui` boots a Flask app that wraps `pwn`. Each "Run" button click is a subprocess call to `wpsqli pwn` writing into a per-run directory. The dashboard polls `/run/<id>/status` every 1.5s; the run page tails `run.log` and refreshes the playbook + artifact list as new files appear.

There is no auth on the dashboard. Bind to `127.0.0.1` only.

## Extension Guide

### Add a payload technique

1. Subclass `BasePayloadFactory` in `wpsqli/payloads/<name>.py`
2. Add `--technique <name>` choice in `cli.py`
3. Add `_exploit_<name>` branch in `engines/exploiter.py`
4. Add a test in `tests/test_payloads.py`

### Add an injection vector

Append a dict to `WP_VECTORS` in `targets/vectors.py`. Detector picks it up automatically.

### Add a WAF tamper

Add a function to `payloads/tamper.py` and register it in `TAMPERS`.

### Add a wordlist tag

Add a `# [TAG]` block to `wordlists/sqli_payloads.txt`. The loader picks it up automatically.

### Add a CLI command

Define a function in `cli.py` decorated with `@cli.command()`. Use `@click.pass_context` to access the shared session.

---

*wpsqli — built by **Christ Jalabi**. MIT-licensed.*
