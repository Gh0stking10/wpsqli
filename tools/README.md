# tools/

Companion scripts that ship alongside `wpsqli` but aren't part of the package itself.

## `crack_wp68.py` and `crack_wp68_parallel.py`

WordPress 6.8 (April 2025) replaced the legacy phpass hash format with a new shape that **hashcat does not natively support**. These scripts implement the format directly in Python.

### The WP 6.8 hash format

```
$wp + bcrypt( base64( HMAC-SHA384( password, key="wp-sha384" ) ) )
```

So `$wp$2y$12$ABCDEF…XYZ` decomposes as:

1. `$wp` — WordPress prefix
2. `$2y$12$…` — standard bcrypt at cost 12, 22-char salt + 31-char hash

To verify a candidate:

1. Compute `HMAC-SHA384(password.strip(), key=b"wp-sha384")` → 48 bytes
2. Base64-encode → 64-char prehash (fits within bcrypt's 72-byte limit)
3. `bcrypt.checkpw(prehash, hash[3:])` (strip the `$wp` prefix to get the bcrypt portion)

Reference: `wp_hash_password()` in `wp-includes/pluggable.php` of any WordPress 6.8+ install.

### Why HMAC-SHA384, not plain SHA384?

WP 6.8's design uses the `wp-sha384` key as a domain separator, so the prehash isn't usable as a plain "compute SHA-384, look it up in a leaked-hash table" attack against pre-WP-6.8 password databases. It's a small but real defense.

### Usage

```bash
# Single-process (1 candidate ≈ 250ms at bcrypt cost 12)
python3 tools/crack_wp68.py '$wp$2y$12$...' wordlist.txt

# Parallel (default: nproc - 1 workers)
python3 tools/crack_wp68_parallel.py '$wp$2y$12$...' wordlist.txt 4

# Read wordlist from stdin
cat wordlist.txt | python3 tools/crack_wp68.py '$wp$2y$12$...' -
```

### Performance reference (Ryzen 7 7730U, 4 cores)

| Wordlist size | Wall time |
|---|---|
| Top 1k common | ~3 min |
| Top 2k common | ~5 min |
| Top 10k common | ~25 min |
| Top 100k common | ~4 hours |
| Full rockyou (~14M) | ~25 days |

Bcrypt at cost 12 is the bottleneck. There is no SIMD speedup; this is purely "wait for the KDF". Use small targeted wordlists, not full rockyou.

### Required dependency

```bash
pip install bcrypt
```

## `wordlists/`

Sample wordlists tuned for WordPress lab targets.

- `wp_admin_quick.txt` — ~170 candidates focused on common admin/wp/lab passwords. Quick first pass before reaching for rockyou.

## Building a custom wordlist

For real engagements, prefer:

1. Site-specific OSINT (company name, founder names, brand terms, year of founding)
2. The username itself with common suffixes (`username`, `username123`, `username!`, `username2024`)
3. The user's email local-part (the part before `@`)
4. Top-N rockyou for breadth, but cap N — bcrypt cost 12 makes large lists impractical

Mix those into one file, then sort + uniq:

```bash
cat osint.txt username_variants.txt rockyou_top1k.txt | sort -u > custom.txt
python3 tools/crack_wp68_parallel.py '<hash>' custom.txt
```

---

*wpsqli — built by **Christ Jalabi**. MIT-licensed.*
