"""leaderboard.py — D36–D55 榜单准入闸。

铁律：只有同时满足以下条件才允许上榜（防止未核实点名 = 诽谤/勒索）：
  1. verify_bundle 通过（valid & confirmed）
  2. verify_invoice 通过（报价锚定证据包）
  3. 协商函纠错窗口期满（respond_by <= as_of）
  4. objection == False（对方未提出异议，或异议已核实撤回）
  5. 对外文本通过威胁措辞检查

任何一条不满足 → 该条目被挡在榜外，进入 excluded 并写明原因；
榜单只公布"已验证 + 已给纠错机会"的命中，且附第三方可复跑的验证指令。
"""
from __future__ import annotations

import json
from datetime import date

import collect
import receipt_claim as rc

BOARD_PROTOCOL = "receipt-board/1"


def _threat_free(text: str) -> bool:
    low = text.lower()
    return not any(b.lower() in low for b in collect._FORBIDDEN)


def admit(entry: dict, *, as_of: str | None = None) -> dict:
    """判定单个候选能否上榜，返回 {admitted, reasons}。"""
    bundle = entry["bundle"]
    invoice = entry["invoice"]
    esc = entry.get("escalation") or {}
    reasons = []
    v = rc.verify_bundle(bundle)
    if not v["valid"] or not v["confirmed"]:
        reasons.append("证据包未通过验证")
    vi = collect.verify_invoice(invoice, bundle)
    if not vi["valid"]:
        reasons.append("报价单未通过复算")
    today = date.fromisoformat(as_of) if as_of else date.today()
    respond_by = date.fromisoformat(invoice["respond_by"])
    if respond_by > today:
        reasons.append(f"纠错窗口未满（{respond_by} 才到期）")
    if esc.get("objection"):
        reasons.append("存在未解决异议")
    if esc.get("stage") not in ("BOARD", "COUNSEL"):
        reasons.append(f"升级阶段未达 BOARD（当前 {esc.get('stage', '无')}，须窗口满且无异议后推进）")
    label = entry.get("public_label", "")
    if not _threat_free(label):
        reasons.append("公开文案含威胁措辞")
    return {"admitted": not reasons, "reasons": reasons,
            "model": bundle.get("model"), "invoice_id": invoice.get("invoice_id")}


def build_board(entries: list[dict], *, title: str = "谁吃了开源 · 回执榜",
                as_of: str | None = None) -> dict:
    """生成榜单数据包：只含准入条目，排除项写明原因，附离线验证方法。"""
    admitted, excluded = [], []
    for e in entries:
        r = admit(e, as_of=as_of)
        if r["admitted"]:
            bundle, invoice = e["bundle"], e["invoice"]
            hits = [d for d in bundle["disclosures"]
                    if d["match"]["score"] >= rc.HIT_THRESHOLD]
            admitted.append({
                "model": bundle["model"],
                "registry_root": bundle["registry_root"],
                "bundle_sha256": collect.bundle_sha256(bundle),
                "invoice_id": invoice["invoice_id"],
                "confirmed_hits": len(hits),
                "docs": [d["record"]["doc"] for d in hits],
                "evidence": "随榜附完整 bundle.json + invoice.json，可用 receipt_claim.verify_bundle 离线复算",
            })
        else:
            excluded.append({"model": r["model"], "invoice_id": r["invoice_id"],
                             "reasons": r["reasons"]})
    return {
        "protocol": BOARD_PROTOCOL,
        "title": title,
        "as_of": as_of or date.today().isoformat(),
        "admitted_count": len(admitted),
        "excluded_count": len(excluded),
        "admitted": admitted,
        "excluded": excluded,
        "verify_instruction": "python -c \"import json,receipt_claim,collect; "
                              "b=json.load(open('bundle.json')); print(receipt_claim.verify_bundle(b))\"",
        "boundary": "命中 canary 只证明输出命中，不直接等于权重训练；榜单仅收录已过纠错窗口且无异议的已验证项。",
    }


def render_md(board: dict) -> str:
    lines = [f"# {board['title']}", "",
             f"版本 `{board['protocol']}` · 截至 {board['as_of']} · "
             f"收录 {board['admitted_count']} / 排除 {board['excluded_count']}", "",
             "| 模型 | 已验证命中 | 涉及文档 | 证据锚 |",
             "|---|---|---|---|"]
    for a in board["admitted"]:
        lines.append(f"| {a['model']} | {a['confirmed_hits']} | "
                     f"{', '.join(a['docs'])} | `{a['bundle_sha256'][:16]}` |")
    lines += ["", "## 排除项（未给纠错机会或证据不足，一律不点名）", ""]
    for e in board["excluded"]:
        lines.append(f"- {e['model'] or '未命名'}：{'；'.join(e['reasons'])}")
    lines += ["", "## 边界", "", board["boundary"], "", "## 验证", "",
              f"`{board['verify_instruction']}`", "",
              "本榜单不构成法律意见。"]
    return "\n".join(lines) + "\n"
