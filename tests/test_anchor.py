"""anchor/2 回归测试：零侵入降解、嵌套捕获 bug、时间单向性、买通实验。"""
import hashlib

import anchor as an
import provenance as pv
import provenance_demo as demo

S = b"test-anchor-secret"


def _receipt():
    reg = pv.BuildRegistry()
    reg.enroll("kernel", demo.SAMPLE)
    probe = pv.Probe(S, reg.root_hex, "p", lic=pv.LicenseVerifier(S, ["LIC"]))
    return probe.attest({"stage": "t"}, license_token=None)


def test_nested_capture_audit_does_not_clobber_outer():
    """回归本次真 bug：内层 capture_audit 不得清空外层事件。"""
    def inner():
        _, ev = an.capture_audit(lambda: open(__import__("os").devnull, "rb").read(0))
        return ev
    _, outer_ev = an.capture_audit(inner)
    assert "open" in outer_ev


def test_l0_keeps_all_four_zero_intrusion_clauses():
    r = _receipt()
    out, ev = an.capture_audit(lambda: an.AnchorL0().attest(r, S))
    rep = an.zero_intrusion_report(ev, out)
    assert rep["kept"] == 4 and rep["events"] == []


def test_l2_must_break_no_open_to_reach_external_root():
    """定理实测：触达 OS 外信任根 ⇒ 至少 1 个 open 事件 ⇒ no_open 破。"""
    r = _receipt()
    a2 = an.AnchorL2(an.SimulatedTpmProvider(S))
    out, ev = an.capture_audit(lambda: a2.attest(r))
    rep = an.zero_intrusion_report(ev, {"anchor_level": 2, "quote": out["quote"]})
    assert rep["kept"] == 3 and rep["clauses"]["no_open"] is False
    assert "open" in rep["events"]
    assert rep["clauses"]["no_pii"] is True
    assert a2.verify(r, out)["anchor_valid"]


def test_l1_attest_offline_vs_submit_online():
    """L1 拆分：生成 bundle 零侵入 4/4；提交到镜像丢 no_open 保 3/4。"""
    r = _receipt()
    domains = [an.WitnessDomain(f"w{i}") for i in range(3)]
    a1 = an.AnchorL1(domains)
    att, ev1 = an.capture_audit(lambda: a1.attest(r))
    assert an.zero_intrusion_report(ev1, att["bundle"])["kept"] == 4
    proof, ev2 = an.capture_audit(lambda: a1.submit(att["bundle"]))
    assert an.zero_intrusion_report(ev2, {"digest": proof["digest"]})["kept"] == 3
    assert a1.verify(r, proof, min_honest=1)["anchor_valid"] is True


def test_hash_chain_time_unidirectionality():
    """改历史节点 → 完整性校验失败，先后不可伪造。"""
    c = an.HashChain("w")
    c.append(b"first", "t1")
    c.append(b"second", "t2")
    assert c.verify() and c.contains(b"first")["seq"] == 0
    c.nodes[0]["payload_sha256"] = "00" * 32
    assert not c.verify()


def test_order_decided_by_mirrors_not_by_ai():
    """买通 AI + 买通 k<N 镜像仍可离线证伪；只有全买通才破。"""
    from anchor_rebuttal import FairAiArbiter
    r = _receipt()
    true_d = an._sha(an._canon(r)).hex()
    fake_d = "ff" * 32
    domains = [an.WitnessDomain(f"w{i}") for i in range(4)]
    a1 = an.AnchorL1(domains)
    a1.submit(a1.attest(r)["bundle"])
    # AI 被买通、2 个镜像被买通，剩 2 个诚实链
    honest = domains[2:]
    claim = FairAiArbiter(compromised=True).claim_order(true_d, fake_d)
    assert claim["declared_first"] == fake_d
    assert all(d.chain.verify() and not d.chain.contains(fake_d.encode())["found"]
               and d.chain.contains(true_d.encode())["found"] for d in honest)
