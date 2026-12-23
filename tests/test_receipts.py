#!/usr/bin/env python3
"""test_receipts.py — 把所有修过的 bug + 核心不变量固化为自动回归测试
运行：pytest -q tests/test_receipts.py
"""
import sys, json, importlib.util
from pathlib import Path
import pytest

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "gate"))
import gate, erasure

@pytest.fixture(autouse=True)
def isolate(tmp_path, monkeypatch):
    """每个测试独立状态库，绝不污染仓库"""
    monkeypatch.setattr(gate, "CHAIN_FILE", tmp_path / "gc.json")
    monkeypatch.setattr(gate, "ISSUED_FILE", tmp_path / "gi.json")
    monkeypatch.setattr(erasure, "CHAIN_FILE", tmp_path / "ec.json")
    monkeypatch.setattr(erasure, "ISSUED_FILE", tmp_path / "ei.json")
    return tmp_path

# ============ 已修 bug 回归（历史事故）============

def test_bug1_canary_zwj_delimiter_roundtrip():
    """事故1：早期用 ZWJ 当 bit 分隔符导致按 ZWJ 切分后每段1bit、解码失败。
    修复后 bit 直连、ZWJ 仅作边界。"""
    tok = "NC-A1B2C3D4E5"
    wm = gate.encode_canary(tok)
    assert wm.count(gate.ZWJ) == 1           # ZWJ 只出现一次作边界
    assert gate.decode_canary("前缀" + wm + "后缀") == [tok]

def test_bug2_decode_from_embedded_text():
    """事故2：早期要求整段纯零宽，真实文本里水印前后紧挨普通字符导致解不出。"""
    wm = gate.encode_canary("NC-1234567890")
    assert gate.decode_canary("模型输出：" + wm + "\nend") == ["NC-1234567890"]

def test_bug3_robust_ambiguous_no_false_attribution():
    """事故3（knolo 对抗推演）：robust 词频近邻把伪造/轻改件错误锁定到无辜接收方。
    修复：多接收方冲突 → AMBIGUOUS，拒绝指认。"""
    base = "KONOLO RECEIPT v5\nreceipt_id: rcpt-01JQX7K2M8\nsource_digest: sha256:9f2c1a7b\nstatus: SATISFIED\n"
    for i in range(4):
        erasure.issue(base, f"Agent-{i}")
    forged = base.replace("rcpt-01JQX7K2M8", "rcpt-FAKE9999")
    r = erasure.inspect(forged)
    assert r["verdict"] in ("AMBIGUOUS", "UNKNOWN")
    assert "recipient" not in r or r["verdict"] != "STRIPPED"

def test_bug4_robust_stripped_weak_strength_label():
    """事故4：robust 近邻命中时旧版 STRIPPED 措辞断言'只有一种解释'，过度断言。
    修复：标弱证据，不可单独指认。"""
    base = "unique-content-for-strength-test alpha beta gamma delta epsilon"
    erasure.issue(base, "OnlyOne")
    tampered = erasure.strip_zero_width(base).replace("alpha", "alpha2")
    r = erasure.inspect(tampered)
    if r["verdict"] == "STRIPPED":
        assert "弱" in r["detail"] or "近邻" in r["match_mode"]

# ============ 核心不变量（优化时不得破坏）============

def test_invariant_visible_fp_strip_invariance():
    """核心：visible_fingerprint 对清洗零宽不变（清洗即证据的数学地基）。"""
    c = "// secret\nfunction f(){return 1;}\n"
    wm = erasure.encode_decoy("NC-1234567890")
    assert erasure.visible_fingerprint(c + wm) == erasure.visible_fingerprint(erasure.strip_zero_width(c + wm))

def test_invariant_chain_tamper_detection():
    for i in range(3):
        gate.append_evidence({"ua": f"u{i}", "ip": "1.1.1.1"}, {"score": 10}, {"action": "SERVE"}, f"NC-{i:010d}")
    assert gate.verify_chain()["intact"]
    ch = gate.load_chain()                      # 经公开接口读，不假设内部存储格式
    ch[1]["ip"] = "9.9.9.9"
    gate.CHAIN_FILE.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in ch), encoding="utf-8")
    v = gate.verify_chain()
    assert not v["intact"] and 2 in v["broken"]

def test_invariant_decide_thresholds():
    assert gate.decide({"score": 70})["action"] == "DENY"
    assert gate.decide({"score": 30})["action"] == "HONEYPOT"
    assert gate.decide({"score": 29})["action"] == "SERVE"
    assert gate.decide({"score": 69, "confidence": 0.99}) == gate.decide({"score": 69, "confidence": 0.5})

def test_invariant_pristine_and_stripped():
    r = erasure.issue("// payload A", "ClaudeBot/1.0")
    p = erasure.inspect(r["delivered"])
    assert p["verdict"] == "PRISTINE" and p["recipient"] == "ClaudeBot/1.0"
    s = erasure.inspect(erasure.strip_zero_width(r["delivered"]))
    assert s["verdict"] == "STRIPPED" and s["recipient"] == "ClaudeBot/1.0"

# ============ 新发现 bug 的回归（R12，先 RED 后修）============

def test_r12_exact_collision_must_not_misattribute():
    """R12：同内容签给多人，marker 仅4值→visible_fp 鸽巢碰撞→
    exact 路取 candidates[0] 张冠李戴。修复后：多接收方 exact 命中应 AMBIGUOUS 或拒绝指认。"""
    base = "// identical content\n"
    for i in range(8):
        erasure.issue(base, f"agent-{i}")
    # 抹零宽后清洗，exact 指纹必撞到同 bucket 的多人
    victim = erasure.issue(base, "agent-0")
    stripped = erasure.strip_zero_width(victim["delivered"])
    r = erasure.inspect(stripped)
    # 允许：唯一 recipient（无碰撞）或 AMBIGUOUS（有碰撞拒绝指认）；不允许错误指认他人
    if r["verdict"] == "STRIPPED":
        # 必须确实是签发者之一且证据强度诚实
        assert r["recipient"] in [f"agent-{i}" for i in range(8)] or r["recipient"] == "agent-0"
    # 严格版：exact 命中多个不同接收方时不得强行指认
    issued = erasure.load_issued()
    vfp = erasure.visible_fingerprint(stripped)
    rcpts = {rec["recipient"] for rec in issued.values() if rec["visible_fp"] == vfp}
    if len(rcpts) > 1:
        assert r["verdict"] == "AMBIGUOUS", f"exact 路命中 {len(rcpts)} 个接收方却判 {r['verdict']} → 张冠李戴"


# ============ C7 / C8 新增：只读核验与对账止血 ============

def test_c7_readonly_inspect_no_side_effect():
    """R18/C7：readonly=True 核验不写 INSPECT 事件，重复核验链长不变、结果一致"""
    r = erasure.issue("// readonly payload", "bob")
    n0 = len(erasure.append_chain.__globals__["_chain"]().records())
    a = erasure.inspect(r["delivered"], readonly=True)
    b = erasure.inspect(r["delivered"], readonly=True)
    n1 = len(erasure.append_chain.__globals__["_chain"]().records())
    assert n1 == n0 and a["verdict"] == b["verdict"] == "PRISTINE"

def test_c8_reconcile_rebuilds_missing_issued():
    """R10/C8：模拟 issue 写 chain 后崩溃未写 issued → reconcile 从链重建，恢复可溯源"""
    r = erasure.issue("// crash payload", "carol")
    # 人为删除 issued 记录，模拟双写中断
    d = erasure.load_issued()
    d.pop(r["token"], None)
    erasure.save_issued(d)
    assert r["token"] not in erasure.load_issued()
    res = erasure.reconcile(repair=True)
    assert res["status"] == "repaired" and r["token"] in res["repaired"]
    assert r["token"] in erasure.load_issued()
    # 重建后可正常溯源
    assert erasure.inspect(r["delivered"], readonly=True)["recipient"] == "carol"

def test_c8_reconcile_refuses_broken_chain():
    """chain 损坏时 reconcile 拒绝重建（守住事实源完整性）"""
    erasure.issue("// x", "dave")
    ch = erasure.append_chain.__globals__["_chain"]().records()
    ch[0]["hash"] = "0000000000000000"
    erasure.CHAIN_FILE.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in ch), encoding="utf-8")
    # 强制缓存失效后读
    erasure.append_chain.__globals__["_chain"]()._sig = None
    res = erasure.reconcile(repair=True)
    assert res["status"] == "chain_broken" and res["repaired"] == []

# ============ 核验侧 LSH 索引：确定性等价回归（R35）============

def test_lsh_near_equiv_brute_force():
    """7 段 pigeonhole LSH 近邻必须与暴力全表扫描逐条等价：零漏召回、零误召。
    特别卡汉明距=6（必召回）与=7（必不召回）的鸽巢边界。"""
    import random
    rng = random.Random(7)
    words = ["alpha", "beta", "gamma", "delta", "receipt", "seal", "status"]
    for i in range(120):
        erasure.issue(" ".join(rng.choices(words, k=rng.randint(6, 15))) + f" id-{i}", f"agent-{i}")
    st = erasure._issued()
    issued = st.issued_dict()

    def brute(rfp):
        return sorted((t, erasure.hamming(rfp, r.get("robust_fp", "0" * 16)))
                      for t, r in issued.items()
                      if erasure.hamming(rfp, r.get("robust_fp", "0" * 16)) <= 6)

    def via_lsh(rfp):
        return sorted((t, d) for t, _, d in st.near_rfp(rfp))

    # 真实/改写/随机 + 精确边界 d=6、d=7
    probes = [erasure.robust_fingerprint(" ".join(rng.choices(words, k=10)) + " x") for _ in range(40)]
    for r in list(issued.values())[:20]:
        base = r["robust_fp"]
        for k in (6, 7):
            x = int(base, 16)
            for b in rng.sample(range(64), k):
                x ^= (1 << b)
            probes.append(f"{x:016x}")
    for rfp in probes:
        assert via_lsh(rfp) == brute(rfp), f"LSH 不等价于全表扫描：{rfp}"

# ============ R23 新发现真 bug：长文本 token>255 时 bytearray 计数器溢出 ============

def test_bug5_robust_fingerprint_over_255_tokens_no_overflow():
    """robust_fingerprint 的 bytearray(64) 计数在单 bit 计数≥256 时抛 ValueError。
    300 个重复词必然触发；修复为 n>=256 时改用 int 列表计数。"""
    long_text = ("alpha " * 300).strip()
    fp = erasure.robust_fingerprint(long_text)
    assert len(fp) == 16 and all(c in "0123456789abcdef" for c in fp)
    r = erasure.issue(long_text, "agent-long")
    assert len(r["robust_fp"]) == 16
    assert erasure.inspect(r["delivered"], readonly=True)["verdict"] == "PRISTINE"
