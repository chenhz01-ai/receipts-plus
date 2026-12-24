"""fault_domain/1 回归测试：N 照算、>=2 门槛、对比排除、更多采样、链证伪。"""
import fault_domain as fd


def _m(i, **over):
    base = {"cloud": f"c{i}", "ca": f"a{i}", "jurisdiction": f"j{i}", "operator": f"o{i}"}
    base.update(over)
    return fd.Mirror(f"w{i}", **base)


def test_nominal_n_never_discounted():
    """约束 1：名义 N 照实计，即使全共享故障域也不抹掉采样量。"""
    ms = [_m(i, cloud="SAME") for i in range(5)]
    assert fd.n_mirrors(ms) == 5
    assert fd.independence_effective(ms)["n_nominal"] == 5


def test_min_two_and_disjoint_threshold():
    """约束 2：独立性需 >=2 且互不共享故障域才生效。"""
    assert not fd.independence_effective([_m(0)])["effective"]
    shared = [_m(0, cloud="S"), _m(1, cloud="S")]
    assert not fd.independence_effective(shared)["effective"]
    indep = [_m(0), _m(1)]
    assert fd.independence_effective(indep)["effective"]
    assert fd.independence_effective(indep)["effective_independence"] == 2


def test_ablation_excludes_shared_cause():
    """约束 4：对比排除——共享任一维度使有效独立性坍缩为 1。"""
    for dim, val in [("cloud", "SAME_C"), ("ca", "SAME_A"),
                     ("jurisdiction", "SAME_J"), ("operator", "SAME_O")]:
        ms = [_m(i, **{dim: val}) for i in range(5)]
        assert fd.independence_effective(ms)["effective_independence"] == 1
        assert fd.min_hitting_set(ms) == [f"{dim}:{val}"]
    full = [_m(i) for i in range(5)]
    assert fd.independence_effective(full)["effective_independence"] == 5
    assert len(fd.min_hitting_set(full)) == 5


def test_more_suspicion_more_samples_monotonic():
    """约束 3：怀疑度 p 上升 → 所需有效独立故障域 M 单调不降。"""
    ps = [0.1, 0.2, 0.3, 0.5, 0.7]
    ms = [fd.required_samples(p, 0.05) for p in ps]
    assert all(ms[i] <= ms[i + 1] for i in range(len(ms) - 1))
    assert all(m >= fd.MIN_INDEPENDENCE for m in ms)
    assert ms[-1] > ms[0]


def test_capture_curve_propagates_by_fault_domain():
    """买通一个共因域，拿下其下所有镜像。"""
    ms = [_m(i, cloud="SAME" if i < 3 else f"c{i}") for i in range(5)]
    cc = fd.capture_curve(ms, {"cloud:SAME"})
    assert set(cc["captured"]) == {"w0", "w1", "w2"}
    assert set(cc["honest"]) == {"w3", "w4"}


def test_required_samples_invalid_p():
    for bad in (0.0, 1.0, -0.1):
        try:
            fd.required_samples(bad)
            assert False
        except ValueError:
            pass
