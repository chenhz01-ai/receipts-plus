"""fault_domain/1 — 把「独立性」从口号变成可度量、可对比排除的量。

第一性原理（四条约束，逐条落成可复算函数）：
  1) 「N 个」仍算 N 个 —— 不因怀疑独立性就抹掉采样量（n_mirrors 照实计）。
  2) 独立性需 >=2 才生效 —— 1 个样本无对比对象，谈不上「独立」（independence_effective 门槛）。
  3) 怀疑越多 → 采样越多 —— 用更多独立故障域把置信度顶上去，而非虚无地打折（required_samples）。
  4) 所有要有对比排除 —— 把共因（同一云 / CA / 辖区 / 运营方）当可操纵变量做对照，
     显影到底是哪个共因在削弱独立性（ablation）。

故障域(fault domain) = 一个共因：买通/故障它即可同时拿下包含它的所有镜像。
  - 名义镜像数 N ≠ 有效独立数；二者并列呈现，不互相替代。
  - 有效独立数 = 两两不共享任何故障域的最大镜像子集大小（故障域上的最大独立集）。
  - 击溃成本 = 拿下全部镜像所需买通的最少故障域数（故障域上的最小 hitting set）。

诚实边界：
  - 买通按「故障域」传播是保守威胁模型；真实对手可能只拿下某域下部分镜像，本模型高估其能力（更安全侧）。
  - 故障域标签由部署方申报；若申报不实（谎称独立），度量随之失真 → 需外部核验标签真实性。
  - 纯 stdlib；不改 provenance.py / anchor.py 任何旧函数体。
"""
from __future__ import annotations

import itertools
import math

PROTOCOL = "RCPT-PROV/2.1-FAULTDOMAIN"
MIN_INDEPENDENCE = 2  # 硬约束：独立性需 >=2 个才谈得上生效

# 故障域维度：买通其中一个标签即拿下该维度受影响的所有镜像
DIMENSIONS = ("cloud", "ca", "jurisdiction", "operator")


class Mirror:
    """一个见证镜像 + 它所属的故障域标签集合。"""

    def __init__(self, name: str, **fault_domains: str):
        self.name = name
        self.fd: dict[str, str] = {k: v for k, v in fault_domains.items() if k in DIMENSIONS}

    def domains(self) -> set[str]:
        return {f"{k}:{v}" for k, v in self.fd.items()}

    def captured_by(self, bought: set[str]) -> bool:
        return bool(self.domains() & bought)

    def __repr__(self):
        return f"Mirror({self.name},{self.fd})"


def n_mirrors(mirrors: list[Mirror]) -> int:
    """名义 N：照实计，不打折（约束 1）。"""
    return len(mirrors)


def all_domains(mirrors: list[Mirror]) -> set[str]:
    d: set[str] = set()
    for m in mirrors:
        d |= m.domains()
    return d


def max_independent_subset(mirrors: list[Mirror]) -> list[Mirror]:
    """两两不共享任何故障域的最大镜像子集大小 = 有效独立数。"""
    best: list[Mirror] = []
    for r in range(len(mirrors), 0, -1):
        for combo in itertools.combinations(mirrors, r):
            used: set[str] = set()
            ok = True
            for m in combo:
                dm = m.domains()
                if used & dm:
                    ok = False
                    break
                used |= dm
            if ok:
                return list(combo)
    return best


def independence_effective(mirrors: list[Mirror]) -> dict:
    """有效独立性判定（>=2 才生效，约束 2）。"""
    subset = max_independent_subset(mirrors)
    k = len(subset)
    return {
        "n_nominal": n_mirrors(mirrors),
        "effective_independence": k,
        "minimum_required": MIN_INDEPENDENCE,
        "effective": k >= MIN_INDEPENDENCE,
        "independent_names": [m.name for m in subset],
        "verdict": ("INDEPENDENCE_ACTIVE" if k >= MIN_INDEPENDENCE
                    else "INDEPENDENCE_INACTIVE（<2，无对比对象，独立性不生效）"),
    }


def min_hitting_set(mirrors: list[Mirror]) -> list[str]:
    """拿下全部镜像所需买通的最少故障域数（击溃成本，越小越脆弱）。"""
    universe = sorted(all_domains(mirrors))
    for r in range(1, len(universe) + 1):
        for combo in itertools.combinations(universe, r):
            s = set(combo)
            if all(m.captured_by(s) for m in mirrors):
                return list(combo)
    return universe


def capture_curve(mirrors: list[Mirror], bought: set[str]) -> dict:
    """买通给定故障域集合后，被拿下 / 仍诚实的镜像。"""
    caught = [m.name for m in mirrors if m.captured_by(bought)]
    honest = [m.name for m in mirrors if not m.captured_by(bought)]
    return {"bought_domains": sorted(bought), "captured": caught,
            "honest": honest, "honest_count": len(honest)}


def required_samples(p: float, alpha: float = 0.05) -> int:
    """约束 3量化：单域被买通概率 p、要求至少 1 域诚实的置信 >=1-alpha。

    P(全部 M 个独立故障域被买通) = p^M <= alpha  =>  M >= ln(alpha)/ln(p)
    """
    if not (0.0 < p < 1.0):
        raise ValueError("p 必须在 (0,1)")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha 必须在 (0,1)")
    return max(MIN_INDEPENDENCE, math.ceil(math.log(alpha) / math.log(p)))


def sampling_table(p_list: list[float], alpha: float = 0.05) -> list[dict]:
    """不同怀疑度 p 下所需「有效独立故障域数」M；并给名义镜像代价下界。"""
    out = []
    for p in p_list:
        m = required_samples(p, alpha)
        out.append({
            "p_compromise_per_domain": p,
            "alpha": alpha,
            "required_effective_independent_domains": m,
            "min_nominal_mirrors_if_all_independent": m,
            "note": "若名义 N 个镜像共享故障域，增加 N 不增加 M，风险不下降",
        })
    return out


def ablation(mirrors_by_case: dict[str, list[Mirror]]) -> dict:
    """约束 4：对比排除共因变量，输出每个对照组的独立性/击溃成本/单域买通后诚实数。

    用法：构造「只改一个共因变量」的对照组，看有效独立数与击溃成本如何变化，
    从而把削弱独立性的那个具体共因排除/确认出来。
    """
    rows = {}
    for case, ms in mirrors_by_case.items():
        ind = independence_effective(ms)
        hit = min_hitting_set(ms)
        # 买通「单一故障域」的最坏情况：选被最多镜像包含的域
        doms = all_domains(ms)
        worst = max(doms, key=lambda d: sum(1 for m in ms if m.captured_by({d}))) if doms else None
        cc = capture_curve(ms, {worst} if worst else set())
        rows[case] = {
            "n_nominal": n_mirrors(ms),
            "effective_independence": ind["effective_independence"],
            "independence_active": ind["effective"],
            "min_domains_to_own_all": len(hit),
            "min_hitting_set": hit,
            "single_domain_worst": worst,
            "honest_after_worst_single_domain": cc["honest_count"],
            "distinct_fault_domains": len(doms),
        }
    # 定位最脆弱与最稳健对照
    by_eff = sorted(rows.items(), key=lambda kv: kv[1]["effective_independence"])
    return {
        "cases": rows,
        "weakest_case": by_eff[0][0] if by_eff else None,
        "strongest_case": by_eff[-1][0] if by_eff else None,
        "excluded_causes": [k for k, v in rows.items() if not v["independence_active"]],
        "verdict": "ABLATION_DONE（共因变量已逐组对照排除）",
    }
