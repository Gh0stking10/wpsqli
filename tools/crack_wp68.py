#!/usr/bin/env python3
"""
Crack a WordPress 6.8+ password hash ($wp$2y$...).
Algorithm:  bcrypt( base64( HMAC-SHA384(password, key="wp-sha384") ) )

Usage:  python3 crack_wp68.py <hash> <wordlist_file>
        python3 crack_wp68.py <hash> -        (read wordlist from stdin)
"""
import base64
import hashlib
import hmac
import sys
import time

import bcrypt


def wp68_check(password: str, target_hash: str) -> bool:
    """Constant-shape check: True iff password produces target_hash under WP 6.8 rules."""
    if not target_hash.startswith("$wp$"):
        return False
    bcrypt_part = target_hash[3:].encode()  # strip "$wp" leaving "$2y$12$..."
    digest = hmac.new(b"wp-sha384", password.strip().encode(), hashlib.sha384).digest()
    pre = base64.b64encode(digest)  # 64 bytes
    return bcrypt.checkpw(pre, bcrypt_part)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    target = sys.argv[1]
    src = sys.stdin if sys.argv[2] == "-" else open(sys.argv[2])

    start = time.time()
    tested = 0
    for line in src:
        pw = line.rstrip("\r\n")
        if not pw:
            continue
        tested += 1
        if wp68_check(pw, target):
            elapsed = time.time() - start
            print(f"\n[+] FOUND password='{pw}' after {tested} candidates in {elapsed:.1f}s")
            return 0
        if tested % 5 == 0:
            print(f"  [.] {tested:4d} tried, "
                  f"rate={tested/(time.time()-start):.1f}/s, "
                  f"current={pw!r}", flush=True)
    elapsed = time.time() - start
    print(f"\n[-] Exhausted {tested} candidates in {elapsed:.1f}s, no match.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
