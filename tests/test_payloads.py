"""Smoke tests for payload generators + wordlist loader."""
from wpsqli.payloads.union import UnionPayloads
from wpsqli.payloads.boolean import BooleanPayloads
from wpsqli.payloads.time_based import TimePayloads
from wpsqli.payloads.error_based import ErrorPayloads
from wpsqli.payloads.tamper import apply_tampers
from wpsqli.utils import wordlist as wl
from wpsqli.post_exploit.hash_export import HashExporter
from wpsqli.post_exploit.shell_drop import WebshellDropper


def test_union_builds():
    ps = UnionPayloads().build(columns_max=3)
    assert any("UNION SELECT" in p.raw for p in ps)


def test_boolean_pairs():
    ps = list(BooleanPayloads().build())
    assert any("1=1" in p.raw for p in ps)
    assert any("1=2" in p.raw for p in ps)


def test_time_delay():
    ps = list(TimePayloads().build(delay=7))
    assert any("SLEEP(7)" in p.raw for p in ps)


def test_error_signatures():
    ps = list(ErrorPayloads().build(query="version()"))
    assert any("extractvalue" in p.raw.lower() for p in ps)


def test_tamper_chain():
    out = apply_tampers("' UNION SELECT 1-- -", ["space2comment", "randomcase"])
    assert "/**/" in out


def test_wordlist_loads():
    items = wl.load()
    assert len(items) > 100
    tags = wl.list_tags()
    assert "BOOLEAN" in tags
    assert "UNION" in tags
    assert "TIME" in tags


def test_wordlist_filter():
    items = wl.load(tags=["BOOLEAN"])
    assert len(items) > 0
    assert all(t == "BOOLEAN" for t, _ in items)


def test_hash_detect():
    a = HashExporter.detect_algo("$P$Bxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    assert a["hashcat_mode"] == 400


def test_shell_payload():
    p = WebshellDropper.build_payload(3, 1, "minimal", "/tmp/x.php")
    assert "INTO OUTFILE" in p
    assert "0x" in p  # hex-encoded shell
