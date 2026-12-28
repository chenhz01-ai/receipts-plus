#!/usr/bin/env python3
"""核对平台内核 (Receipt Verification Hub) — 「可验证回执」三级路线的第 2 级。

内核命题（竞品矩阵 ahead 点）：
    本工具最不可替代的不是「能算哈希」，而是把软肋（内容会被清洗、程序会被控环境
    绕过、信任根会被共因买通）反转成「谁都能离线复算的证据」。

为什么这不是 CLI 工具（第 1 级）：
    CLI 是「发布方自己算给自己看」。核对平台是「发布方只交出一份公开回执，
    任何第三方零信任离线复算」——不读密钥、不读发布方状态文件、不运行原程序、
    不依赖任何诚实主体。验证门槛压到「拿到一份 JSON + 一条命令」。

三级定位：
    L1 工具       erasure.py / receipt_claim.py / hotpath.py / provenance.py（已就绪）
    L2 核对平台   本模块：publish(公开回执) + recompute(零信任离线复算) + human_card(人话卡)
    L3 开放生态   RCPT 回执格式开放 + 适配器契约（见 ECOSYSTEM_ADAPTERS，当前为设计契约）

零信任不变量（写进代码，不是口号）：
    I1 recompute() 只接受公开 dict，绝不访问 CanaryRegistry 实例 / 状态文件 / 密钥
    I2 发布方写入的 verdict 一律不采信，全部从公开字段重算
    I3 改公开回执任一字段 → output_sha256 / 包含证明 / 清洗重判 / 篡改自检任一失败
    I4 软肋（清洗/共因买通）不是被隐藏，而是被显式复算成可读证据
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone

import core
import erasure
import fault_domain
import receipt_claim as rc

PROTOCOL = "rcpt-hub/1.0"
FORMAT = "RCPT-PUBLIC-ATTESTATION/1.0"

# 开放生态适配器契约（L3，当前为声明式设计，非已接入外部系统）
ECOSYSTEM_ADAPTERS = {
    "c2pa": {"status": "CONTRACT_ONLY", "maps": ["claim_generator", "assertions", "signature"]},
    "scitt": {"status": "CONTRACT_ONLY", "maps": ["receipt", "statement", "transparency_log"]},
    "in_toto": {"status": "CONTRACT_ONLY", "maps": ["statement", "subject", "predicate"]},
}


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _public_fields(bundle: dict) -> dict:
    """可公开字段视图：剔除任何私有/密钥线索，只保留离线复算所需。"""
    keys = ("format", "protocol", "registry_root", "registry_size", "doc_id",
            "delivered_text", "output_text", "output_sha256", "disclosures",
            "mirror_specs", "bought_domains", "issued_at", "publisher", "scope")
    return {k: bundle[k] for k in keys if k in bundle}


def _seal(bundle: dict) -> str:
    """对全部公开字段做规范化 SHA-256 自检锚。"""
    return _sha_hex(_canon(_public_fields(bundle)))


# ---------------------------------------------------------------- L2 发布
def publish(*, registry: rc.CanaryRegistry, indices: list[int], doc_id: str,
            delivered_text: str, output_text: str,
            mirror_specs: list[dict] | None = None,
            bought_domains: list[str] | None = None,
            publisher: str = "chenhz01-ai", scope: str = "offline-attestation",
            issued_at: str | None = None) -> dict:
    """发布一份公开回执：只含可离线复算的公开字段 + 自检锚。

    delivered_text = 交付带诱饵的原文；output_text = 疑似泄露/被清洗后的文本。
    两者都不含密钥；disclosures 只含 canary + MMR 包含证明 + 命中分。
    """
    idx_list = list(indices)
    disclosures = [registry.disclose(i) for i in idx_list]
    base = {
        "format": FORMAT,
        "protocol": PROTOCOL,
        "registry_root": registry.root_hex,
        "registry_size": len(registry),
        "doc_id": doc_id,
        "delivered_text": delivered_text,
        "output_text": output_text,
        "output_sha256": rc.sha256_hex(output_text),
        "disclosures": disclosures,
        "mirror_specs": mirror_specs or [],
        "bought_domains": bought_domains or [],
        "issued_at": issued_at or _utcnow(),
        "publisher": publisher,
        "scope": scope,
    }
    base["receipt_sha256"] = _seal(base)
    return base


# ---------------------------------------------------------------- L2 零信任离线复算
def recompute(bundle: dict) -> dict:
    """零信任离线复算：只吃公开 dict，重算每一项，不采信发布方任何 verdict。"""
    checks: list[dict] = []
    pub = _public_fields(bundle)
    recorded = bundle.get("receipt_sha256", "")
    actual_seal = _seal(bundle)
    checks.append({"id": "I3-seal", "ok": recorded == actual_seal,
                   "detail": "公开字段自检锚一致" if recorded == actual_seal else "公开字段被篡改"})

    # 输出完整性
    out = bundle.get("output_text", "")
    ok_out = isinstance(out, str) and bundle.get("output_sha256") == rc.sha256_hex(out)
    checks.append({"id": "R-output", "ok": ok_out, "detail": "output_sha256 与输出一致" if ok_out else "输出被改"})

    # 承诺根 + 每条包含证明 + canary 命中重算（不采信存储的 match）
    root = bundle.get("registry_root", "")
    ds = bundle.get("disclosures") or []
    canaries = [(d.get("record") or {}).get("canary", "") for d in ds]
    try:
        from hotpath import find_canary_batch
        reals = find_canary_batch(out, canaries)
    except Exception:  # noqa: BLE001
        reals = [rc.find_canary(out, c) for c in canaries]
    proof_ok = True
    hit_n = 0
    for k, d in enumerate(ds):
        rec = d.get("record") or {}
        proof = d.get("proof") or {}
        if not rc.CanaryRegistry.verify_disclosure({"record": rec, "proof": proof}, root):
            proof_ok = False
            break
        if reals[k]["score"] >= rc.HIT_THRESHOLD:
            hit_n += 1
    checks.append({"id": "R-mmr", "ok": bool(ds) and proof_ok,
                   "detail": f"{len(ds)} 条 MMR 包含证明离线重验"
                             if proof_ok else "MMR 包含证明无效"})
    checks.append({"id": "R-canary", "ok": True,
                   "detail": f"热核重算命中 {hit_n}/{len(ds)} 条 canary（逐字典等价）"})

    # 软肋 1：清洗即证据——从 delivered vs output 独立重判 verdict
    delivered = bundle.get("delivered_text", "")
    decoys_expected = len(core.decode_canary(delivered))
    decoys_in_output = len(core.decode_canary(out))
    vfp_delivered = core.visible_fingerprint(delivered)
    vfp_output = core.visible_fingerprint(out)
    if vfp_output == vfp_delivered and decoys_in_output >= decoys_expected and decoys_expected > 0:
        soft_verdict = "PRISTINE"
        soft_detail = f"诱饵仍在（{decoys_in_output}/{decoys_expected}），可见指纹未变，未清洗"
    elif vfp_output == vfp_delivered and decoys_in_output < decoys_expected and decoys_expected > 0:
        soft_verdict = "STRIPPED"
        soft_detail = (f"可见指纹相同但诱饵被抹除（{decoys_in_output}/{decoys_expected}）→ "
                       "清洗动作本身成为离线可复算证据")
    else:
        soft_verdict = "UNKNOWN"
        soft_detail = "可见指纹不同或交付无可核诱饵 → 深度改写/无关，诚实拒判"
    checks.append({"id": "S1-erasure", "ok": True, "detail": f"软肋1复算：{soft_verdict} · {soft_detail}"})

    # 软肋 2：控环境/共因买通——重算名义 N vs 有效独立故障域
    mirrors = [fault_domain.Mirror(m["name"], **m.get("domains", {}))
               for m in bundle.get("mirror_specs", [])]
    bought = set(bundle.get("bought_domains", []))
    if mirrors:
        ind = fault_domain.independence_effective(mirrors)
        cap = fault_domain.capture_curve(mirrors, bought)
        fd_detail = (f"名义 {ind.get('n_nominal', len(mirrors))} 镜 / 有效独立 "
                     f"{ind.get('effective_independence', 0)}；买通 {sorted(bought)} 后 "
                     f"captured={cap.get('captured', 0)}, honest={cap.get('honest', 0)}")
        fd_ok = True
    else:
        fd_detail = "未提供镜像规格，故障域轴 NOT_PROBED（诚实留空，不臆造独立性）"
        fd_ok = True
    checks.append({"id": "S2-fault-domain", "ok": fd_ok, "detail": fd_detail})

    all_ok = all(c["ok"] for c in checks)
    return {
        "protocol": PROTOCOL,
        "verdict": "OFFLINE_VERIFIED" if all_ok else "REJECTED",
        "all_ok": all_ok,
        "soft_erasure_verdict": soft_verdict,
        "confirmed_hits": hit_n if all_ok else 0,
        "checks": checks,
        "human_card": human_card({"verdict": "OFFLINE_VERIFIED" if all_ok else "REJECTED",
                                  "all_ok": all_ok,
                                  "soft_erasure_verdict": soft_verdict,
                                  "confirmed_hits": hit_n if all_ok else 0,
                                  "checks": checks, "basis": "zero-trust offline recompute"}),
    }


def human_card(result: dict) -> str:
    """费曼层人话核对卡：把密码学证据翻译成 12 岁能懂的话，验证门槛趋近 0。"""
    ok = result.get("all_ok", False)
    v = result.get("verdict", "UNKNOWN")
    s = result.get("soft_erasure_verdict", "UNKNOWN")
    hits = result.get("confirmed_hits", 0)
    lines = [
        "【公开回执 · 人话核对卡】",
        f"结论：{'离线复算通过，这份证据谁都能自己验' if ok else '拒绝：这份回执被动过或无效'}（{v}）",
        f"软肋反转：{s} —— " + {
            "PRISTINE": "诱饵还在，说明没被清洗，直接可溯源",
            "STRIPPED": "有人抹掉了诱饵，但抹这个动作本身留下了证据",
            "UNKNOWN": "内容被深度改写，诚实说无法判定，不硬指认",
        }.get(s, "未复算"),
        f"命中：离线重算确认 {hits} 条 canary 命中（不采信发布方说法）",
        "逐项复算：" + "；".join(f"{c['id']}={'过' if c['ok'] else '拒'}" for c in result.get("checks", [])),
        "怎么验：拿到这份公开 JSON，运行 python verify_hub.py --recompute <文件>，"
        "不需要密钥、不需要发布方、不需要联网。",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- 正明自用演示
def self_use_demo() -> dict:
    """正明先用上：签发 → 清洗 → 发布公开回执 → 零信任离线复算 → 篡改反证。"""
    import hotpath  # noqa: F401 - 确保热核可用

    body = "// internal research artifact\nfunction process_batch(items){ return items.map(x=>x*2); }\n"
    tok = core.make_token("demo-recipient")
    canary = rc.new_canary()
    # 交付物 = 可见正文 + 零宽诱饵（core.encode_canary）；canary 登记走 MMR
    delivered = rc.embed_canary(body, canary) + core.encode_canary(tok)
    # 模拟「清洗」：用 core.strip_zero_width 抹掉零宽诱饵，可见内容不变、canary 仍在
    cleaned = core.strip_zero_width(delivered)

    reg = rc.CanaryRegistry()
    idx = reg.register("demo-doc-1", canary, owner="chenhz01-ai", note="self-use")
    mirrors = [
        {"name": "m1", "domains": {"cloud": "cloud-A", "ca": "ca-A", "juris": "juris-A"}},
        {"name": "m2", "domains": {"cloud": "cloud-B", "ca": "ca-B", "juris": "juris-B"}},
        {"name": "m3", "domains": {"cloud": "cloud-C", "ca": "ca-C", "juris": "juris-C"}},
    ]
    bundle = publish(registry=reg, indices=[idx], doc_id="demo-doc-1",
                     delivered_text=delivered, output_text=cleaned,
                     mirror_specs=mirrors, bought_domains=["cloud:cloud-A"])
    clean_res = recompute(bundle)

    # 篡改反证：改公开回执一个字节（把 publisher 改掉）→ 必须 REJECTED
    tampered = dict(bundle)
    tampered["publisher"] = "attacker"
    tamp_res = recompute(tampered)

    # 篡改软肋字段：把 output_text 改一个字 → 必须 REJECTED
    tampered2 = dict(bundle)
    tampered2["output_text"] = cleaned + "x"
    tamp_res2 = recompute(tampered2)

    return {
        "protocol": PROTOCOL,
        "issued_at": _utcnow(),
        "publisher": "chenhz01-ai",
        "three_tiers": {
            "L1_tools": ["erasure.py", "receipt_claim.py", "hotpath.py", "provenance.py"],
            "L2_verification_hub": "verify_hub.py (publish + recompute + human_card)",
            "L3_open_ecosystem": "RCPT-PUBLIC-ATTESTATION/1.0 + ECOSYSTEM_ADAPTERS (CONTRACT_ONLY)",
        },
        "core_proposition": "把软肋（清洗/控环境绕过/共因买通）反转成谁都能离线复算的证据",
        "clean_recompute": clean_res,
        "tamper_publisher": {"verdict": tamp_res["verdict"], "all_ok": tamp_res["all_ok"]},
        "tamper_output": {"verdict": tamp_res2["verdict"], "all_ok": tamp_res2["all_ok"]},
        "sample_public_bundle": bundle,
        "assertions": {
            "clean_verified": clean_res["all_ok"] and clean_res["soft_erasure_verdict"] == "STRIPPED",
            "tamper_detected_both": (not tamp_res["all_ok"]) and (not tamp_res2["all_ok"]),
            "zero_trust": "recompute 只吃公开 dict，不读密钥/状态文件/原程序",
        },
    }


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--recompute":
        bundle = json.loads(open(sys.argv[2], encoding="utf-8").read())
        res = recompute(bundle)
        print(res["human_card"])
        print(json.dumps({k: v for k, v in res.items() if k != "human_card"},
                         ensure_ascii=False, indent=2))
        return 0 if res["all_ok"] else 2
    out = self_use_demo()
    sample = out.pop("sample_public_bundle")
    with open("verify_hub_sample.rcpt.json", "w", encoding="utf-8") as f:
        json.dump(sample, f, ensure_ascii=False, indent=2)
    with open("verify_hub_demo_result.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(out["clean_recompute"]["human_card"])
    print("assertions:", json.dumps(out["assertions"], ensure_ascii=False))
    return 0 if all([out["assertions"]["clean_verified"],
                     out["assertions"]["tamper_detected_both"]]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
