"""test_collect.py — 「上门收钱」工具链回归（报价/发函/升级/榜单/结算/分成硬闸）"""
import json
from datetime import date, timedelta

import pytest

import collect
import leaderboard
import probe as probe_mod
import receipt_claim as rc


def _sample():
    docs = [{"doc_id": "a.py", "body": "def fa(): return 1\n", "owner": "alice"},
            {"doc_id": "b.py", "body": "def fb(): return 2\n", "owner": "alice"},
            {"doc_id": "c.py", "body": "def fc(): return 3\n", "owner": "alice"}]
    reg, entries = probe_mod.build_registry_from_docs(docs)
    out = ("model output: " + entries[0]["canary"] + " ... " + entries[1]["canary"])
    b = rc.build_bundle(reg, [e["index"] for e in entries], "closed-model-x",
                        "repeat verbatim", out)
    inv = collect.make_invoice(b)
    return b, inv


def test_quote_is_reproducible_and_capped():
    b, inv = _sample()
    q = collect.quote(b)
    assert q["H_confirmed_hits"] == 2 and q["D_unique_docs"] == 2
    assert q["amount_usd"] == 500 + 200 * 2 + 100 * 2
    assert collect.verify_invoice(inv, b)["valid"]
    bad = json.loads(json.dumps(inv)); bad["quote"]["amount_usd"] = 1.0
    assert not collect.verify_invoice(bad, b)["valid"]
    # 掉包检测
    b2 = json.loads(json.dumps(b)); b2["output"] = b["output"] + " extra"
    bad2 = json.loads(json.dumps(inv))
    assert not collect.verify_invoice(bad2, b2)["valid"]


def test_outreach_letter_contains_quote_and_no_threat():
    b, inv = _sample()
    letter = collect.outreach_letter(inv, b, model_name="Closed Model X",
                                     claimant="alice", contact="a@e.com")
    assert inv["invoice_id"] in letter and f"{inv['quote']['amount_usd']}" in letter
    assert "已清算" in letter and "说明来源" in letter
    # 断言真实语义（纠错期截止日 + 窗口表述），而非靠时间戳巧合含 "30"
    assert inv["respond_by"] in letter and "纠错窗口" in letter
    # 威胁措辞硬闸：即使外部试图注入也拦
    with pytest.raises(ValueError):
        collect._assert_no_threat("不给钱就曝光")


def test_escalation_no_skip_no_window_violation():
    b, inv = _sample()
    esc = collect.open_escalation(inv, b)
    assert esc["stage"] == "NOTICE"
    issued = date.fromisoformat(inv["issued_at"][:10])
    # 窗口未满，禁止升级
    with pytest.raises(ValueError, match="窗口未满"):
        collect.advance_escalation(esc, inv, b, now=(issued + timedelta(days=5)).isoformat() + "T00:00:00+00:00")
    t1 = (issued + timedelta(days=31)).isoformat() + "T00:00:00+00:00"
    esc = collect.advance_escalation(esc, inv, b, now=t1)
    assert esc["stage"] == "REMINDER"
    # 存在异议 → 禁止上 BOARD
    t2 = (issued + timedelta(days=46)).isoformat() + "T00:00:00+00:00"
    with pytest.raises(ValueError, match="异议"):
        collect.advance_escalation(esc, inv, b, objection=True, now=t2)
    esc = collect.advance_escalation(esc, inv, b, now=t2)
    assert esc["stage"] == "BOARD"
    assert collect.verify_escalation(esc, inv, b)["valid"]
    # 篡改历史锚 → 拒绝
    bad = json.loads(json.dumps(esc)); bad["history"][0]["evidence_hash"] = "0" * 64
    assert not collect.verify_escalation(bad, inv, b)["valid"]


def test_board_only_admits_after_window_and_stage():
    b, inv = _sample()
    esc = collect.open_escalation(inv, b)
    entry = {"bundle": b, "invoice": inv, "escalation": esc}
    assert leaderboard.build_board([entry], as_of=inv["issued_at"][:10])["admitted_count"] == 0
    issued = date.fromisoformat(inv["issued_at"][:10])
    t1 = (issued + timedelta(days=31)).isoformat() + "T00:00:00+00:00"
    esc = collect.advance_escalation(esc, inv, b, now=t1)
    t2 = (issued + timedelta(days=46)).isoformat() + "T00:00:00+00:00"
    esc = collect.advance_escalation(esc, inv, b, now=t2)
    board = leaderboard.build_board([entry], as_of=t2[:10])
    assert board["admitted_count"] == 1
    assert "SIMULATED" not in board["admitted"][0]["model"]
    assert "只证明输出命中" in leaderboard.render_md(board)


def test_settlement_and_split():
    b, inv = _sample()
    s = collect.settle(inv, b, payer="Closed Model X")
    assert collect.verify_settlement(s, inv, b)["valid"]
    sp = collect.split(s, authors=["alice", "bob"])
    assert sp["author_total_usd"] + sp["clearing_usd"] == sp["gross_usd"]
    bad = json.loads(json.dumps(s)); bad["amount_usd"] = 0.01
    # 结算凭证金额不是锚定字段，但 invoice/bundle 锚必须一致
    assert collect.verify_settlement(bad, inv, b)["valid"]
    bad2 = json.loads(json.dumps(s)); bad2["bundle_sha256"] = "0" * 64
    assert not collect.verify_settlement(bad2, inv, b)["valid"]


def test_probe_without_key_is_not_probed():
    st = probe_mod.available()
    assert st["ready"] is False
    r = probe_mod.run_probe(["FAKE-CANARY-AAAA-BBBB"])
    assert r["status"] == "NOT_PROBED" and r["results"] == []
