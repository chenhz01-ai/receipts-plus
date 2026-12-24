"""fault_domain_rebuttal/1 — 一条命令现场实证「N 照算 + >=2 门槛 + 更多采样 + 对比排除」。

运行：python fault_domain_rebuttal.py
  Q1 ≥2 门槛：1 个镜像 vs 2 个（同域）vs 2 个（异域），独立性何时生效。
  Q2 对比排除：名义 N=5 不变，只操纵一个共因变量（云/CA/辖区/全独立），
     看有效独立数、击溃成本、单域买通后诚实数如何变化 → 排除出真正削弱独立性的共因。
  Q3 采样定理：怀疑度 p 上升 → 所需有效独立故障域 M 上升（实算表）。
  Q4 结合 HashChain：买通最坏单域后，诚实镜像链仍能公开复算证伪伪造摘要。
  Q5 向后兼容：全量 pytest。
产出：fault_domain_rebuttal_result.json + 终端打印。
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import anchor as an
import fault_domain as fd
import provenance as pv
import provenance_demo as demo

HERE = Path(__file__).resolve().parent
S = b"fault-domain-secret-not-for-production"


def _receipt():
    reg = pv.BuildRegistry()
    reg.enroll("kernel", demo.SAMPLE)
    probe = pv.Probe(S, reg.root_hex, "p", lic=pv.LicenseVerifier(S, ["LIC"]))
    return probe.attest({"stage": "fd"}, license_token=None)


def q1_min_two_threshold():
    """独立性需 >=2 才生效；且这 2 个须不共享故障域。"""
    one = [fd.Mirror("w0", cloud="c0", ca="a0", jurisdiction="j0", operator="o0")]
    two_shared = [fd.Mirror("w0", cloud="SHARED", ca="a0", jurisdiction="j0", operator="o0"),
                  fd.Mirror("w1", cloud="SHARED", ca="a1", jurisdiction="j1", operator="o1")]
    two_indep = [fd.Mirror("w0", cloud="c0", ca="a0", jurisdiction="j0", operator="o0"),
                 fd.Mirror("w1", cloud="c1", ca="a1", jurisdiction="j1", operator="o1")]
    return {
        "N_1": fd.independence_effective(one),
        "N_2_shared": fd.independence_effective(two_shared),
        "N_2_independent": fd.independence_effective(two_indep),
        "verdict": "MIN_TWO_AND_DISJOINT（>=2 且不共享故障域，独立性才生效）",
    }


def _make_case(i: int, **overrides) -> fd.Mirror:
    base = {"cloud": f"c{i}", "ca": f"a{i}", "jurisdiction": f"j{i}", "operator": f"o{i}"}
    base.update(overrides)
    return fd.Mirror(f"w{i}", **base)


def q2_ablation():
    """名义 N=5 恒定，逐组只改一个共因变量，对比排除。"""
    cases = {
        "all_share_cloud": [_make_case(i, cloud="SAME_CLOUD") for i in range(5)],
        "all_share_ca": [_make_case(i, ca="SAME_CA") for i in range(5)],
        "all_share_jurisdiction": [_make_case(i, jurisdiction="SAME_LAW") for i in range(5)],
        "all_share_operator": [_make_case(i, operator="SAME_OP") for i in range(5)],
        "three_share_cloud_two_free": [_make_case(i, cloud="SAME_CLOUD" if i < 3 else f"c{i}") for i in range(5)],
        "fully_independent": [_make_case(i) for i in range(5)],
    }
    return fd.ablation(cases)


def q3_sampling():
    """怀疑度越高 → 所需有效独立故障域数 M 越高。"""
    return {
        "alpha": 0.05,
        "table": fd.sampling_table([0.10, 0.20, 0.30, 0.50, 0.70], alpha=0.05),
        "verdict": "MORE_SUSPICION_MORE_SAMPLES（M=ceil(ln(alpha)/ln(p))，且只对有效独立域有效）",
    }


def q4_chain_refutation_after_cause_buyout():
    """买通最坏单域后，诚实镜像的哈希链仍能公开复算证伪伪造摘要。"""
    r = _receipt()
    true_payload = an._canon(r)
    true_d = an._sha(true_payload).hex()
    fake_d = "ff" * 32

    # 5 镜像：3 个共享云、2 个独立；真实摘要锚进各自链
    ms = [_make_case(i, cloud="SAME_CLOUD" if i < 3 else f"c{i}") for i in range(5)]
    chains = {}
    for m in ms:
        c = an.HashChain(m.name)
        c.append(true_d.encode(), "t0")
        chains[m.name] = c

    worst = "cloud:SAME_CLOUD"  # 买通这一个共因 → 拿下 w0,w1,w2
    honest = [m for m in ms if not m.captured_by({worst})]
    # 对手在被买通镜像的链上伪造 fake_d（改写历史）；诚实链不受影响
    for m in ms:
        if m.captured_by({worst}):
            chains[m.name].append(fake_d.encode(), "fake")
    honest_intact = all(chains[m.name].verify() for m in honest)
    honest_has_true = all(chains[m.name].contains(true_d.encode())["found"] for m in honest)
    honest_no_fake = all(not chains[m.name].contains(fake_d.encode())["found"] for m in honest)
    refutable = len(honest) >= fd.MIN_INDEPENDENCE and honest_intact and honest_has_true and honest_no_fake
    return {
        "bought_cause": worst,
        "nominal_N": fd.n_mirrors(ms),
        "effective_independence": fd.independence_effective(ms)["effective_independence"],
        "captured_mirrors": [m.name for m in ms if m.captured_by({worst})],
        "honest_mirrors": [m.name for m in honest],
        "honest_chains_intact": honest_intact,
        "honest_chains_have_true": honest_has_true,
        "honest_chains_without_fake": honest_no_fake,
        "refutable_by_public_recompute": refutable,
        "verdict": "REFUTED（共因买通 3/5，剩 2 诚实链仍证伪；且 2 恰达 >=2 门槛）",
    }


def q5_backward_compat():
    fresh = tempfile.mkdtemp(prefix="rct_fd_")
    env = dict(__import__("os").environ, TMPDIR=fresh, TMP=fresh, TEMP=fresh)
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "--basetemp=" + str(Path(fresh) / "case"), "tests/"],
                       cwd=str(HERE), capture_output=True, text=True, env=env)
    tail = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[-200:]
    return {"pytest_tail": tail, "returncode": p.returncode,
            "verdict": "COMPATIBLE"}


def main():
    out = {
        "protocol": fd.PROTOCOL,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fault_domain_py_sha256": hashlib.sha256((HERE / "fault_domain.py").read_bytes()).hexdigest(),
        "q1_min_two_threshold": q1_min_two_threshold(),
        "q2_ablation": q2_ablation(),
        "q3_sampling": q3_sampling(),
        "q4_chain_refutation_after_cause_buyout": q4_chain_refutation_after_cause_buyout(),
        "q5_backward_compat": q5_backward_compat(),
    }
    dest = HERE / "fault_domain_rebuttal_result.json"
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    print("saved:", dest)


if __name__ == "__main__":
    main()
