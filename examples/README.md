# examples/

Sanitized output from a real `wpsqli pwn` run against `lab/labvuln/`. Lets you see the artifact shape without having to set up the lab first.

```
examples/
└── pwn-labvuln/
    ├── playbook.json          ← per-phase outcome record (the canonical run log)
    ├── detect.json            ← detect-phase findings: ERROR + BOOLEAN, with payloads
    ├── exploit_wp_users.json  ← UNION dump: column_count, context, dumped admin row
    └── REPORT.md              ← auto-generated markdown report rendered from playbook
```

## What this run did

Single command:

```bash
wpsqli pwn \
  -u 'http://127.0.0.1:8080/wp-admin/admin-ajax.php?action=labvuln_lookup&id=1' \
  --param id --skip-recon \
  --out-dir examples/pwn-labvuln
```

What `wpsqli` did under the hood, in 33 seconds:

1. **scan** — skipped (we passed `--skip-recon`)
2. **enum** — skipped
3. **detect** — fired ~50 payloads at the `id` parameter, found the ERROR-based and BOOLEAN-based vectors light up
4. **exploit** — multi-context UNION probe → integer context wins → column count = 3 → reflected column = 0 → dumped `wp_users` (user_login, user_pass, user_email)

The `_note` field inside `exploit_wp_users.json` flags this as a sanitized example — the real run extracted a live hash. Everything else (SQL strings, MariaDB version, schema metadata) is from the actual run.

## Reading the artifacts

### playbook.json

The canonical "what happened" record. Each phase has `name`, `ok`, `duration_s`, `summary`, `artifact` (path to deeper details).

### detect.json

A list of `Finding` objects (from `wpsqli/engines/detector.py`). Each contains the exact payload, evidence string, and a confidence score.

### exploit_wp_users.json

The `Exploiter` result. `extracted` is the interesting dict — note `context: "0"` indicates the integer-context probe was the one that landed (string-context payloads would have been `"1' "` instead).

### REPORT.md

Markdown render of the playbook, suitable for sharing or version-controlling. The CLI auto-renders this on every `pwn` run.

---

*wpsqli — built by **Christ Jalabi**. MIT-licensed.*
