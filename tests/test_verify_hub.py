"""核对平台内核回归：零信任不变量 + 两个真实修过的 bug。"""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_hub as vh
import core
import receipt_claim as rc


@pytest.fixture
def clean_bundle():
    body = "// artifact\nfunction f(){ return 1; }\n"
    tok = core.make_token("t")
    canary = rc.new_canary()
    delivered = rc.embed_canary(body, canary) + core.encode_canary(tok)
    cleaned = core.strip_zero_width(delivered)
    reg = rc.CanaryRegistry()
    idx = reg.register("d1", canary, owner="chenhz01-ai")
    mirrors = [
        {"name": "m1", "domains": {"cloud": "cA", "ca": "aA", "juris": "jA"}},
        {"name": "m2", "domains": {"cloud": "cB", "ca": "aB", "juris": "jB"}},
    ]
    return vh.publish(registry=reg, indices=[idx], doc_id="d1",
                      delivered_text=delivered, output_text=cleaned,
                      mirror_specs=mirrors, bought_domains=["cloud:cA"])


def test_clean_zero_trust_recompute(clean_bundle):
    res = vh.recompute(clean_bundle)
    assert res["all_ok"] and res["verdict"] == "OFFLINE_VERIFIED"
    assert res["soft_erasure_verdict"] == "STRIPPED"
    assert res["confirmed_hits"] == 1
    # I2：发布方写入的 verdict 一律不采信
    forged = dict(clean_bundle)
    forged["verdict"] = "PRISTINE"
    forged["soft_verdict"] = "PRISTINE"
    assert vh.recompute(forged)["soft_erasure_verdict"] == "STRIPPED"


@pytest.mark.parametrize("field,val", [
    ("publisher", "attacker"),
    ("registry_size", 999999),
    ("output_text", "tampered"),
    ("registry_root", "0" * 64),
])
def test_tamper_any_public_field_rejected(clean_bundle, field, val):
    t = dict(clean_bundle)
    t[field] = val
    res = vh.recompute(t)
    assert not res["all_ok"]
    assert res["verdict"] == "REJECTED"


# BUG-1 回归：human_card 曾漏传 all_ok，导致 all_ok=True 却显示「拒绝」
def test_human_card_matches_all_ok(clean_bundle):
    res = vh.recompute(clean_bundle)
    assert "离线复算通过" in res["human_card"]
    assert "拒绝" not in res["human_card"].split("\n")[1]
    tampered = dict(clean_bundle)
    tampered["publisher"] = "attacker"
    bad = vh.recompute(tampered)
    assert "拒绝" in bad["human_card"].split("\n")[1]


# BUG-2 回归：CLI --recompute 曾要求 argv>=4（沉默回落到 demo），篡改也返回 0
def test_cli_recompute_exit_codes(tmp_path, clean_bundle):
    clean_p = tmp_path / "clean.rcpt.json"
    tamper_p = tmp_path / "tamper.rcpt.json"
    clean_p.write_text(json.dumps(clean_bundle, ensure_ascii=False), encoding="utf-8")
    t = copy.deepcopy(clean_bundle)
    t["registry_size"] = 123456
    tamper_p.write_text(json.dumps(t, ensure_ascii=False), encoding="utf-8")
    script = str(Path(__file__).resolve().parents[1] / "verify_hub.py")
    py = sys.executable
    r_clean = subprocess.run([py, script, "--recompute", str(clean_p)],
                             capture_output=True, text=True)
    r_tamper = subprocess.run([py, script, "--recompute", str(tamper_p)],
                              capture_output=True, text=True)
    assert r_clean.returncode == 0, r_clean.stdout + r_clean.stderr
    assert r_tamper.returncode == 2, r_tamper.stdout + r_tamper.stderr
    assert "离线复算通过" in r_clean.stdout
    assert "拒绝" in r_tamper.stdout


def test_self_use_demo_assertions():
    out = vh.self_use_demo()
    assert out["assertions"]["clean_verified"]
    assert out["assertions"]["tamper_detected_both"]
