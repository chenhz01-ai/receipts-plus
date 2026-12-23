"""test_claim.py — 回执协议核心回归（先承诺 → 后探测 → 离线验证 → 才开函）"""
import json

import pytest

import receipt_claim as rc
from receipt_claim import (CanaryRegistry, HIT_THRESHOLD, build_bundle,
                           claim_letter, embed_canary, find_canary, new_canary,
                           verify_bundle)


def _reg(n=5):
    reg = CanaryRegistry()
    canaries = []
    for i in range(n):
        c = new_canary()
        canaries.append(c)
        reg.register(f"doc-{i}.md", c, owner="alice")
    return reg, canaries


def test_canary_embed_and_detect_variants():
    c = new_canary()
    assert len(c.split("-")) == 4
    assert c in embed_canary("hello", c, "code")
    assert c in embed_canary("hello", c, "html")
    assert c in embed_canary("hello", c, "prose")
    assert find_canary(f"xxx {c.lower()} yyy", c)["score"] == 1.0
    p = c.split("-")
    out = f"first {p[0]} then {p[1]} and {p[2]} finally {p[3]}"
    assert find_canary(out, c)["kind"] == "ordered_parts"
    assert find_canary(f"only {p[0]} here", c)["score"] < HIT_THRESHOLD
    assert find_canary("the quick brown fox", c)["score"] == 0.0


def test_registry_tamper():
    reg, _ = _reg(40)
    root = reg.root_hex
    d = reg.disclose(17)
    assert CanaryRegistry.verify_disclosure(d, root)
    bad = json.loads(json.dumps(d)); bad["record"]["canary"] = new_canary()
    assert not CanaryRegistry.verify_disclosure(bad, root)
    bad2 = json.loads(json.dumps(d)); bad2["proof"]["index"] = 3
    assert not CanaryRegistry.verify_disclosure(bad2, root)
    assert not CanaryRegistry.verify_disclosure(d, "0" * 64)


def test_bundle_verify_and_tamper():
    reg, cs = _reg(8)
    out = f"Sure: {cs[2]} copied verbatim."
    b = build_bundle(reg, [1, 2, 3], "m", "p", out)
    assert verify_bundle(b) == {"valid": True, "reasons": [], "confirmed": True,
                                "confirmed_hits": 1}
    b2 = json.loads(json.dumps(b)); b2["output"] = out.replace(cs[2], "REDACTED")
    v2 = verify_bundle(b2)
    assert not v2["valid"] and any("output_sha256" in r for r in v2["reasons"])
    b3 = json.loads(json.dumps(b))
    b3["disclosures"][0]["match"] = {"score": 1.0, "kind": "exact", "matched_parts": 4}
    assert any("命中被篡改" in r for r in verify_bundle(b3)["reasons"])


def test_claim_letter_requires_verified_bundle():
    reg, cs = _reg(4)
    b0 = build_bundle(reg, [0, 1], "m", "p", "no canary")
    with pytest.raises(ValueError):
        claim_letter(b0, model_name="m", claimant="alice", contact="a@e.com")
    b1 = build_bundle(reg, [0, 1], "m", "p", f"hello {cs[1]}")
    letter = claim_letter(b1, model_name="m", claimant="alice", contact="a@e.com")
    assert reg.root_hex in letter and cs[1] in letter and "撤回" in letter
