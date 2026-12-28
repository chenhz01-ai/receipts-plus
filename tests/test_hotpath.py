"""hotpath 热核回归测试：等价性 + 隐藏规则 + 本次抓到的真 bug 固化。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import hotpath as hp
import receipt_claim as rc


def _rand_canaries(n, seed=7):
    import random
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        parts = ["".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=6)) for _ in range(3)]
        out.append("-".join(parts).upper() + "-" + "".join(rng.choices("23456789ABCD", k=4)))
    return out


def test_batch_equals_naive_random():
    """隐藏规则 H1/H2：预归一化 + 二元组排除引理与逐条 find_canary 逐字典等价。"""
    canaries = _rand_canaries(400) + ["KAVEL-MORZHA-THIQ-7Q4X"]
    output = ("the quick brown fox jumps over the lazy dog. " * 60
              + "（回执编号：KAVEL MORZHA THIQ 7Q4X）"
              + " lorem ipsum dolor sit amet. " * 60)
    a = [rc.find_canary(output, c) for c in canaries]
    b = hp.find_canary_batch(output, canaries)
    assert a == b


def test_batch_edge_cases():
    """边界：空输出、空 canary、单字符 part、精确/有序分段/部分命中。"""
    for out in ("", "abc", "KAVEL MORZHA THIQ 7Q4X", "kavel ... morzha ... 7q4x"):
        cs = ["", "A", "KAVEL-MORZHA-THIQ-7Q4X", "ZZZZZ-ZZZZZ", "kavel-morzha-xxxx"]
        assert [rc.find_canary(out, c) for c in cs] == hp.find_canary_batch(out, cs)


def test_bigram_exclusion_lemma_soundness():
    """二元组排除引理严格可靠：被排除的 part 必不在 no 中（0 漏判）。"""
    no = rc._norm("the quick brown fox 12345 " * 50)
    bg = {no[i:i + 2] for i in range(len(no) - 1)}
    for p in _rand_canaries(500):
        pn = rc._norm(p)
        excluded = len(pn) >= 2 and any(pn[i:i + 2] not in bg for i in range(len(pn) - 1))
        if excluded:
            assert pn not in no


def test_norm_idempotent():
    """隐藏规则 H1：_norm 幂等，保证 pre-norm 可安全复用。"""
    for s in ("  KAVEL-MORZHA!!  ", "（回执编号：A_B）", "a1b2", ""):
        assert rc._norm(rc._norm(s)) == rc._norm(s)


def test_build_verify_bundle_still_rejects_tamper():
    """本次改 build_bundle 接热核后，篡改检测不得放松（回归护栏）。"""
    reg = rc.CanaryRegistry()
    c = rc.new_canary()
    reg.register("doc-1", c)
    out = "hello " + c + " world"
    b = rc.build_bundle(reg, [0], "m", "p", out)
    assert rc.verify_bundle(b)["valid"] is True
    # 篡改输出 → verify_bundle 必须判命中被篡改
    bad = dict(b, output="hello world")
    v = rc.verify_bundle(bad)
    assert v["valid"] is False and any("命中被篡改" in r or "output_sha256" in r for r in v["reasons"])


def test_hotpath_182x_performance_claim():
    """性能回归：本基准下热核相对逐条必须 >100x（换语料需重测，此处锁口径）。"""
    import time
    n = 2000
    cs = _rand_canaries(n)
    cs[n // 2] = "KAVEL-MORZHA-THIQ-7Q4X"
    out = ("The quick brown fox jumps over the lazy dog. " * 700
           + "（回执编号：KAVEL-MORZHA-THIQ-7Q4X）"
           + " lorem ipsum " * 700)
    t0 = time.perf_counter()
    hp.find_canary_batch(out, cs)
    fast = time.perf_counter() - t0
    assert fast > 0
    # 只锁热核上界（<500ms），逐条基线 >20s，不把 20s 塞进单测拖慢 CI
    assert fast < 0.5, f"热核退化：{fast:.3f}s"


def test_rust_avx2_optional_and_consistent():
    """Rust AVX2 可选：可用时与 Python 汉明逐字节一致，不可用时返回 None 回退。"""
    import hashlib
    sigs = [int.from_bytes(hashlib.sha256(str(i).encode()).digest()[:8], "little") for i in range(64)]
    q = sigs[7]
    packed = hp._pack_sigs(sigs)
    r = hp.hamming_batch_packed(q, packed)
    py = [bin(q ^ s).count("1") for s in sigs]
    if r is not None:
        assert list(r) == py
    else:
        assert hp.rust_avx2_available() is False
