"""provenance/1 回归测试：抗洗白、抠单函数、负样本、运行回执、护栏、安全自检。"""
import ast
import hashlib
import json
from pathlib import Path

import pytest

import provenance as pv
import provenance_demo as demo

SECRET = b"test-secret-only"


def _lic():
    return pv.LicenseVerifier(SECRET, authorized_tokens=["LIC-OK"])


def _reg():
    reg = pv.BuildRegistry(threshold=0.60)
    reg.enroll("kernel", demo.SAMPLE)
    return reg


# ---------- 1. 构建期：抗洗白 + 函数级质变 + 负样本
def test_skeleton_resists_all_laundering_while_file_sha_fails():
    reg = _reg()
    base_sha = hashlib.sha256(demo.SAMPLE.encode()).hexdigest()
    for name, fn in demo.TRANSFORMS.items():
        out = fn(demo.SAMPLE)
        assert (hashlib.sha256(out.encode()).hexdigest() == base_sha) == (name == "identical")
        assert reg.match(out)["status"] == "MATCH", name


def test_steal_single_core_function_matches():
    """质变回归：文件级漏检(0.4844<0.60)，函数级必须命中抠走的单函数。"""
    reg = _reg()
    tree = ast.parse(demo.SAMPLE)
    fn = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "calibrate"][0]
    stolen = demo.launder_rename(ast.unparse(ast.Module(body=[fn], type_ignores=[])))
    m = reg.match(stolen)
    assert m["status"] == "MATCH"
    assert m["best"]["qualname"] == "calibrate"


def test_unrelated_real_sources_do_not_match():
    """78 对真实源码骨架相似度最高 <0.60；函数级登记对无关文件 NO_MATCH。"""
    reg = _reg()
    here = Path(__file__).resolve().parents[1]
    files = sorted(here.glob("*.py"))
    sigs = {f.name: pv.skeleton_signature(f.read_text(encoding="utf-8")) for f in files}
    mx = 0.0
    names = list(sigs)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            mx = max(mx, pv.signature_jaccard(sigs[a], sigs[b]))
    assert mx < 0.60
    other = (here / "collect.py").read_text(encoding="utf-8")
    assert reg.match(other)["status"] == "NO_MATCH"


def test_skeleton_not_trivially_always_true():
    """改动核心算子/常数应降相似度，证明指纹长在骨架而非恒真。"""
    base_sig = pv.skeleton_signature(demo.SAMPLE)
    mutated = demo.SAMPLE.replace("gain=0.5", "gain=0.9").replace("if x <= eps:", "if x >= eps:")
    sim = pv.signature_jaccard(pv.skeleton_signature(mutated), base_sig)
    assert 0.0 < sim < 1.0


def test_function_leaf_mmr_proof_and_tamper():
    reg = pv.BuildRegistry()
    reg.enroll("kernel", demo.SAMPLE)
    leaf = reg.entries[0]["leaf"]
    proof = reg.prove(leaf and reg.entries[0]["idx"])
    assert pv.BuildRegistry.verify_proof(leaf, proof)
    bad = dict(leaf, qualname="tampered")
    assert not pv.BuildRegistry.verify_proof(bad, proof)


# ---------- 2. 运行期：授权静默 / 未授权凭证 / 篡改拒绝 / 无 PII
def test_authorized_silent_unlicensed_receipt():
    reg = _reg()
    probe = pv.Probe(SECRET, reg.root_hex, "calibrate:core", lic=_lic())
    ok = probe.attest({"stage": "c"}, license_token="LIC-OK")
    no = probe.attest({"stage": "c"}, license_token=None)
    assert ok["auth_state"] == "AUTHORIZED"
    assert no["auth_state"] == "UNLICENSED_RUN"
    assert pv.Probe.verify(no, SECRET)["valid"]
    assert set(no["env"]) <= {"os", "machine", "py"}


def test_receipt_tamper_and_wrong_secret_rejected():
    reg = _reg()
    probe = pv.Probe(SECRET, reg.root_hex, "p1", lic=_lic())
    r = probe.attest({"stage": "x"})
    for k, v in (("ts", "1999-01-01T00:00:00Z"), ("ctx_digest", "00" * 32),
                 ("program_root", "ff" * 32)):
        bad = dict(r, **{k: v})
        assert not pv.Probe.verify(bad, SECRET)["valid"]
    assert not pv.Probe.verify(r, b"wrong-secret")["valid"]
    bad_env = dict(r, env=dict(r["env"], username="alice"))
    assert not pv.Probe.verify(bad_env, SECRET)["valid"]


def test_ledger_only_accepts_verified_unlicensed_unique():
    reg = _reg()
    probe = pv.Probe(SECRET, reg.root_hex, "p1", lic=_lic())
    led = pv.RuntimeLedger(SECRET)
    ok = probe.attest({"s": 1}, license_token="LIC-OK")
    bad = probe.attest({"s": 1})
    tampered = dict(bad, ts="2000-01-01T00:00:00Z")
    assert not led.add(ok)["accepted"]          # 授权不入账
    assert led.add(bad)["accepted"]
    assert not led.add(bad)["accepted"]          # 去重
    assert not led.add(tampered)["accepted"]     # 篡改拒
    assert led.stats()["H_confirmed_runs"] == 1


# ---------- 3. 主张期：透明报价 + 协商函护栏
def test_quote_reproducible_capped_and_letter_guardrail():
    reg = _reg()
    probe = pv.Probe(SECRET, reg.root_hex, "p1", lic=_lic())
    led = pv.RuntimeLedger(SECRET)
    for _ in range(5):
        led.add(probe.attest({"s": "run"}))
    q = pv.transparent_quote(led)
    p = q["params"]
    expect = min(p["base_fee"] + p["per_run"] * 5 + p["per_env"] * (q["counts"]["D_unique_env"] - 1),
                 p["cap_usd"])
    assert q["amount_usd"] == expect
    assert q["anchored_root"] == reg.root_hex
    letter = pv.runtime_letter(q, claimant="chenhz01-ai", respondent="Acme")
    assert "纠错" not in letter and "核对与说明来源" in letter
    with pytest.raises(ValueError):
        pv.runtime_letter({"protocol": pv.PROTOCOL}, claimant="a", respondent="b")
    with pytest.raises(ValueError):
        pv._assert_no_threat("不给钱就曝光")


# ---------- 4. 安全自检：本模块无外联/子进程/文件写入/PII
def test_module_has_no_exfiltration_or_pii_primitives():
    src = (Path(__file__).resolve().parents[1] / "provenance.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden_mods = {"socket", "subprocess", "urllib", "requests", "http", "ftplib", "smtplib"}
    forbidden_calls = {"system", "popen", "socket", "connect", "urlopen", "open"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not ({a.name.split(".")[0] for a in node.names} & forbidden_mods)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_mods
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_calls


# ---------- 5. v1.1 较真加固：精确判决 / 信息量门槛 / 跨程序锚定 / 动态审计
def test_exact_jaccard_avoids_minhash_false_positive():
    """极简骨架只差 >/<：MinHash 误报 0.6094，精确 Jaccard 0.5676 拒。"""
    a = '''def f(items, k):
    out = []
    for x in items:
        if x > k:
            out.append(x)
    return out
'''
    b = a.replace("x > k", "x < k")
    mh = pv.signature_jaccard(pv.skeleton_signature(a), pv.skeleton_signature(b))
    ex = pv.exact_jaccard(pv.structural_shingles(a), pv.structural_shingles(b))
    assert mh >= 0.60 and ex < 0.60


def test_min_shingles_information_gate():
    """shingle 信息量不足的短函数拒绝登记，判定也不命中。"""
    short = '''def f(items, k):
    out = []
    for x in items:
        if x > k:
            out.append(x)
    return out
'''
    assert len(pv.structural_shingles(short)) < pv.MIN_SHINGLES
    with pytest.raises(ValueError):
        pv.BuildRegistry().enroll("short", short)
    assert pv.BuildRegistry().match(short)["status"] == "NO_MATCH"


def test_cross_program_impersonation_refuted():
    reg = pv.BuildRegistry()
    reg.enroll("kernel", demo.SAMPLE)
    probe = pv.Probe(SECRET, reg.root_hex, "p", lic=_lic())
    r = probe.attest({"s": 1}, license_token=None)
    assert pv.Probe.verify(r, SECRET, expected_root=reg.root_hex)["valid"]
    assert not pv.Probe.verify(r, SECRET, expected_root="ff" * 32)["valid"]
    led = pv.RuntimeLedger(SECRET, expected_root="ff" * 32)
    assert not led.add(r)["accepted"]


def test_dynamic_audit_zero_side_effect_events():
    """sys.addaudithook 动态实测：attest+verify 窗口零文件/网络/子进程/exec 事件。"""
    import sys
    events = []
    reg = pv.BuildRegistry()
    reg.enroll("kernel", demo.SAMPLE)
    probe = pv.Probe(SECRET, reg.root_hex, "p", lic=_lic())
    sys.addaudithook(lambda ev, args: events.append(ev))
    events.clear()
    rec = probe.attest({"s": "dyn"})
    ok = pv.Probe.verify(rec, SECRET)
    forbidden = {"open", "os.system", "subprocess.Popen", "socket.connect",
                 "urllib.Request", "exec", "compile", "socket.gethostname", "_wmi.exec_query"}
    assert ok["valid"] and not (set(events) & forbidden)

