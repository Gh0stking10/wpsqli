<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg">
    <img alt="wpsqli — WordPress SQL Injection Toolkit" src="docs/assets/logo-dark.svg" width="600">
  </picture>
</p>

<p align="center">
  <strong>By <a href="#author">Christ Jalabi</a></strong> &nbsp;·&nbsp;
  Security research project &nbsp;·&nbsp;
  MIT-licensed
</p>

> **A WordPress SQL injection toolkit with a CLI, a one-shot end-to-end pipeline, and a web dashboard. Includes a deliberately-vulnerable companion plugin so you can exercise the whole chain offline.**

`wpsqli` is a security-research tool. It detects and exploits SQLi in WordPress installations and ships with everything you need to learn the workflow on a target you own:

- A **CLI** with 23 subcommands covering recon → detection → exploitation → post-exploit (`scan`, `enum`, `detect`, `exploit`, `dump`, `shell`, `hashes`, `auth-login`, `pipeline`, …)
- **`wpsqli pwn`** — one command that runs scan → enum → detect → exploit end-to-end and writes a per-phase `playbook.json` + an auto-rendered `REPORT.md`
- **`wpsqli gui`** — a Flask web dashboard that wraps `pwn` (form to launch a run, live phase progress, downloadable artifacts, rendered report inline)
- **`lab/labvuln/`** — a deliberately-vulnerable WordPress plugin shipping two real-world anti-patterns (raw `$_GET` concatenation in an AJAX handler + raw `ORDER BY` concatenation in a REST route)
- **`tools/crack_wp68_parallel.py`** — a Python cracker for the WP 6.8+ password format (`$wp$2y$12$…`), which **hashcat does not natively support**. Implements the wrapped bcrypt with HMAC-SHA384 prehash directly.
- **`examples/pwn-labvuln/`** — a sanitized end-to-end run output so you can see the artifact shape without setting up the lab

---

## Quick demo (90 seconds)

```bash
# 1. Install
git clone <this-repo>.git wpsqli && cd wpsqli
pip install -r requirements.txt
pip install -e .

# 2. Drop the vulnerable lab plugin into a local WordPress (see lab/README.md)
cp lab/labvuln/labvuln.php /path/to/wordpress/wp-content/plugins/labvuln/
# ... activate it ...

# 3. Run the whole chain in one command
wpsqli pwn \
  -u 'http://127.0.0.1:8080/wp-admin/admin-ajax.php?action=labvuln_lookup&id=1' \
  --param id --skip-recon --out-dir ./loot

# Output:
#   ✓ scan       (skipped)
#   ✓ enum       (skipped)
#   ✓ detect     2 findings: ['error', 'boolean']
#   ✓ exploit    union OK — column_count=3, context=0,
#                mysql_version=11.8.1-MariaDB-4,
#                wp_users dumped: admin | $wp$2y$12$… | admin@example.com
#   playbook → ./loot/playbook.json
#   report   → ./loot/REPORT.md
```

Or click through it in a browser:

```bash
pipx inject wpsqli flask         # one-time
wpsqli gui --port 5050           # → http://127.0.0.1:5050/
```

---

## What's interesting about this project

This isn't just another CLI wrapper. The interesting parts:

### 1. WordPress 6.8 ships a hash format hashcat doesn't support

WP 6.8 (April 2025) replaced phpass with `$wp` + `bcrypt(base64(HMAC-SHA384(password, "wp-sha384")))`. The HMAC key is a domain separator that prevents leaked-hash-table reuse against pre-6.8 databases. Hashcat has no native mode for this (it has mode 400 for legacy phpass; that doesn't apply here). `tools/crack_wp68.py` implements the algorithm directly. See [`tools/README.md`](tools/README.md) for the math.

### 2. WordPress applies `wp_magic_quotes()` to GET/POST/COOKIE input

Single-quote payloads get backslash-escaped before they reach the SQL string. So **string-context SQLi via `$_GET` is silently broken in WP** — payloads must be integer-context (`0 UNION SELECT…`, not `' UNION SELECT…`). This is widely known but inconsistently handled; the patched `wpsqli` exploiter probes both contexts and locks in the one that lands.

### 3. `wpsqli pwn` writes a structured playbook, not just stdout

Every phase is recorded with `ok`, `duration_s`, `summary`, and `artifact` path. The auto-rendered `REPORT.md` is just a markdown view of that playbook. Re-runnable, diffable, version-controllable.

### 4. The GUI is a *thin* wrapper

`wpsqli gui` doesn't reimplement anything. The `▶ run pwn` button is literally a `subprocess.Popen(["wpsqli", "pwn", ...])` writing into a per-run directory. The browser polls the run status every 1.5 s. No websockets, no celery, ~180 lines of Flask.

---

## Install

```bash
# As a pipx app (recommended, isolates the venv)
pipx install -e .
pipx inject wpsqli flask     # only if you want the GUI

# Or in a regular venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Verify:

```bash
wpsqli --help
wpsqli                       # → banner + command matrix + Quick Start
```

## Repository layout

```
wpsqli/
├── README.md                  # ← you are here
├── LICENSE                    # MIT
├── requirements.txt
├── setup.py
│
├── wpsqli/                    # the python package
│   ├── cli.py                 # Click router — 23 subcommands
│   ├── targets/               # WP fingerprint + enumeration + vector catalog
│   ├── payloads/              # UNION / boolean / time / error / stacked / tamper
│   ├── engines/               # detector, exploiter, extractor, waf_tester
│   ├── post_exploit/          # hash export, webshell drop, session harvest
│   ├── reports/               # JSON / HTML / Markdown writer
│   ├── gui/                   # Flask dashboard (app.py + templates + style.css)
│   ├── utils/                 # session, auth, wordlist loader, logger
│   └── wordlists/             # bundled tagged SQLi payloads
│
├── docs/
│   ├── RUNBOOK.md             # every command, in execution order
│   ├── ARCHITECTURE.md        # package layout + data flow + extension guide
│   └── EXAMPLE-REPORT.md      # full demo report from a real lab run
│
├── lab/
│   ├── README.md              # how to install + the two anti-patterns explained
│   └── labvuln/labvuln.php    # the deliberately-vulnerable plugin (single file)
│
├── examples/
│   ├── README.md
│   └── pwn-labvuln/           # sanitized example run (detect.json, exploit_*.json,
│                              # playbook.json, REPORT.md)
│
├── tools/
│   ├── README.md              # WP 6.8 hash format explained
│   ├── crack_wp68.py          # single-process cracker
│   ├── crack_wp68_parallel.py # multi-core cracker
│   └── wordlists/
│       └── wp_admin_quick.txt # ~170 candidates tuned for WP admin targets
│
└── tests/                     # smoke tests
```

## Command reference (the 23)

`wpsqli` with no subcommand shows this matrix plus a Quick Start section. Top-level grouping:

| Group | Commands |
|---|---|
| **Recon** | `scan`, `enum`, `fingerprint` |
| **Detection** | `detect`, `fuzz`, `tamper-test` |
| **Exploitation** | `exploit`, `dump`, `dbs`, `tables`, `columns` |
| **Post-Exploit** | `shell`, `hashes`, `sessions`, `file-read` |
| **Auth** | `auth-login` |
| **Workflow** | `pipeline`, `pwn`, `gui`, `replay`, `report` |
| **Wordlist** | `wordlist` |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for which modules each command touches.

## Documentation

- **[`docs/RUNBOOK.md`](docs/RUNBOOK.md)** — every command in execution order, copy-pasteable
- **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — package layout, data flow, extension guide
- **[`docs/EXAMPLE-REPORT.md`](docs/EXAMPLE-REPORT.md)** — what a full report looks like
- **[`lab/README.md`](lab/README.md)** — the deliberately-vulnerable plugin's anti-patterns explained
- **[`tools/README.md`](tools/README.md)** — the WP 6.8 hash format and how to crack it

## Status / roadmap

Working today (verified end-to-end against `lab/labvuln/`):

- ✅ Recon (`scan`, `enum`)
- ✅ Detection — ERROR, BOOLEAN, UNION (UNION via `pwn` — see known limit below)
- ✅ Exploitation — UNION dump with multi-context probe, ERROR-based version/db/user pulls
- ✅ Workflow — `pwn` one-shot + `gui` dashboard
- ✅ WP 6.8+ hash cracker

Known limits:

- 🟡 `Detector._test_target` still uses string-context UNION probes. UNION shows up in `wpsqli exploit` (which has the multi-context fix) but doesn't yet light up in `wpsqli detect` against integer-context targets. Mechanical fix — port `_INJECTION_CONTEXTS` from exploiter to detector.
- 🟡 `wpsqli file-read` calls into UNION via `custom_query`, but the patched exploiter only honors `dump_table` + `columns` for UNION. `custom_query` works for ERROR/BOOLEAN/TIME today.
- 🟡 TIME-based fuzzing stalls under PHP's built-in dev server because parallel `SLEEP()` queries serialize at the request layer. Use `--threads 1` or run against Apache/nginx.
- 🟡 No native authenticated fuzzing demo yet — `auth-login` works, the wiring through `--cookie` works, but the lab walkthrough doesn't currently cover an authed pass.

Open work (next iteration):

- ORDER BY injection vector for `lab/labvuln/`'s second anti-pattern
- Port multi-context UNION probe into `Detector`
- Honor `custom_query` on the UNION exploit path

## Author

Built by **Christ Jalabi**.

If you want to use it, fork it, or build on it — go ahead. If you find a bug, open an issue. If you want to credit the project somewhere, the canonical citation is:

> wpsqli — WordPress SQL Injection Toolkit, by Christ Jalabi.

## License

MIT. See [`LICENSE`](LICENSE).

## A note on responsibility

`wpsqli` and `lab/labvuln/` are published for security research and education. Run them against systems you own or have explicit written permission to test. Don't expose the GUI to the internet — there's no auth on the dashboard. Don't leave `labvuln` active on shared hosting. The `lab/README.md` ends with cleanup steps for a reason.
