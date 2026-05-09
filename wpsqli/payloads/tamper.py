"""
WAF-evasion tampers. Each function takes a payload string and returns a mutated string.
Combine them with `apply_tampers(payload, ['space2comment','randomcase'])`.
"""
import random
import urllib.parse


def space2comment(p): return p.replace(" ", "/**/")
def space2plus(p):    return p.replace(" ", "+")
def randomcase(p):
    return "".join(c.upper() if random.random() < 0.5 else c.lower() for c in p)
def url_encode(p):    return urllib.parse.quote(p, safe="")
def double_url(p):    return urllib.parse.quote(urllib.parse.quote(p, safe=""), safe="")
def hex_encode_strings(p):
    # replace 'foo' literals with 0x666f6f
    import re
    def repl(m):
        return "0x" + m.group(1).encode().hex()
    return re.sub(r"'([^']+)'", repl, p)
def comment_keywords(p):
    for kw in ["UNION", "SELECT", "FROM", "WHERE", "AND", "OR"]:
        p = p.replace(kw, kw[0] + "/**/" + kw[1:])
    return p


TAMPERS = {
    "space2comment": space2comment,
    "space2plus": space2plus,
    "randomcase": randomcase,
    "url_encode": url_encode,
    "double_url": double_url,
    "hex_strings": hex_encode_strings,
    "comment_kw": comment_keywords,
}


def apply_tampers(payload, names):
    for n in names:
        fn = TAMPERS.get(n)
        if fn:
            payload = fn(payload)
    return payload
