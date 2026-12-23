"""collect.py — 「上门收钱」工具链（receipt-collect/1）。

把"开源铺路、闭源收钱"从一句怨气变成一条可执行、可核验、可升级的收款闭环：

    bundle(证据包)  →  quote(透明报价)  →  invoice(许可报价单)
        →  notice(协商函 / 30天纠错窗口)
        →  escalation(四级阶梯，每步留哈希与时间，禁止跳级)
        →  settle(付款后签发"已清算"凭证，可公开验证)
        →  split(作者 / 清算所分成账本)

设计原则（也是护城河）：
  * 报价用公开可复现公式，不漫天要价 —— 避免被定性为"碰瓷/勒索"。
  * 先核实、先协商、给纠错窗口 —— 未过 verify_bundle 一律不开单、不发函。
  * 不以曝光换钱 —— 升级到榜单前必须窗口期满且无异议；文中禁止威胁措辞。
  * 合规通道 —— 对方付款即拿可公开验证的"已清算"凭证，给对方台阶。

诚实边界：命中 canary ≠ 证明权重训练；本工具产出的是"许可协商证据"，
不构成法律意见，正式主张前须执业律师复核。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from receipt_claim import (GUARDRAILS, HIT_THRESHOLD, PROTOCOL, _canon,
                           claim_letter, verify_bundle)

COLLECT_PROTOCOL = "receipt-collect/1"
SETTLE_PROTOCOL = "receipt-settle/1"

# 透明公开报价（USD）：可复现，不因对象身份浮动
BASE_FEE_USD = 500.0            # 首次清算基础费
PER_CONFIRMED_HIT_USD = 200.0   # 每个已验证命中
PER_UNIQUE_DOC_USD = 100.0      # 每个被命中的独立文档
MAX_INVOICE_USD = 50000.0       # 封顶，防止被解读为漫天要价
DEFAULT_CORRECTION_DAYS = 30
DEFAULT_AUTHOR_SHARE = 0.70     # 作者分成比例（清算所 30%）

# 升级阶梯：每级都必须等上一级窗口期满且无异议
STAGES = ("NOTICE", "REMINDER", "BOARD", "COUNSEL")
STAGE_DAYS = {"NOTICE": 30, "REMINDER": 14, "BOARD": 14}

# 禁止出现在对外文本里的威胁措辞（硬闸，防止被定性为勒索）
_FORBIDDEN = ("不给钱就曝光", "不给钱就公开", "否则曝光", "付钱否则",
              "不给就发", "pay or we publish", "or we expose")


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _sha(obj) -> str:
    return hashlib.sha256(_canon(obj)).hexdigest()


def bundle_sha256(bundle: dict) -> str:
    """证据包内容哈希：报价单/协商函/升级记录/结算凭证都锚定它，防掉包。"""
    return _sha(bundle)


def _confirmed(bundle: dict) -> list[dict]:
    return [d for d in bundle["disclosures"] if d["match"]["score"] >= HIT_THRESHOLD]


def _guard_verified(bundle: dict) -> dict:
    v = verify_bundle(bundle)
    if not v["valid"] or not v["confirmed"]:
        raise ValueError(f"证据包未通过验证，拒绝进入收款流程：{v}")
    return v


def _assert_no_threat(text: str):
    low = text.lower()
    for bad in _FORBIDDEN:
        if bad.lower() in low:
            raise ValueError(f"对外文本含威胁措辞「{bad}」，已拦截")


# ---------------------------------------------------------------- 报价
def quote(bundle: dict, *, base_fee: float = BASE_FEE_USD,
          per_hit: float = PER_CONFIRMED_HIT_USD,
          per_doc: float = PER_UNIQUE_DOC_USD,
          cap: float = MAX_INVOICE_USD) -> dict:
    """透明、可复现的报价公式。任何人可用同一输入重算出同一金额。"""
    v = _guard_verified(bundle)
    hits = _confirmed(bundle)
    docs = {d["record"]["doc"] for d in hits}
    raw = base_fee + per_hit * len(hits) + per_doc * len(docs)
    amount = min(raw, cap)
    return {
        "formula": "min(base + per_hit*H + per_doc*D, cap)",
        "params": {"base": base_fee, "per_hit": per_hit, "per_doc": per_doc, "cap": cap},
        "H_confirmed_hits": len(hits),
        "D_unique_docs": len(docs),
        "raw_usd": round(raw, 2),
        "amount_usd": round(amount, 2),
        "capped": raw > cap,
        "verify": v,
    }


def make_invoice(bundle: dict, *, invoice_id: str | None = None,
                 correction_days: int = DEFAULT_CORRECTION_DAYS,
                 **quote_kwargs) -> dict:
    """生成许可报价单，锚定证据包哈希。"""
    q = quote(bundle, **quote_kwargs)
    bsha = bundle_sha256(bundle)
    iid = invoice_id or ("RCT-INV-" + bsha[:12])
    issued = _utcnow()
    return {
        "protocol": COLLECT_PROTOCOL,
        "invoice_id": iid,
        "bundle_sha256": bsha,
        "registry_root": bundle["registry_root"],
        "model": bundle["model"],
        "quote": q,
        "correction_days": correction_days,
        "issued_at": issued,
        "respond_by": (datetime.fromisoformat(issued) +
                       timedelta(days=correction_days)).date().isoformat(),
        "compliance_channel": "付款即签发可公开验证的 receipt-settle/1「已清算」凭证",
        "guardrails": list(GUARDRAILS),
    }


def verify_invoice(invoice: dict, bundle: dict) -> dict:
    """第三方复算：报价单必须锚定该证据包，且金额与公式一致。永远返回结构化结果。"""
    errs = []
    bv = verify_bundle(bundle)
    if not bv["valid"]:
        return {"valid": False,
                "reasons": ["证据包无效：" + "；".join(bv["reasons"])],
                "expected_amount_usd": None}
    if invoice.get("protocol") != COLLECT_PROTOCOL:
        errs.append("protocol 不匹配")
    if invoice.get("bundle_sha256") != bundle_sha256(bundle):
        errs.append("bundle_sha256 与证据包不一致（掉包）")
    if invoice.get("registry_root") != bundle.get("registry_root"):
        errs.append("registry_root 不一致")
    q = quote(bundle)
    for field in ("amount_usd", "raw_usd", "H_confirmed_hits", "D_unique_docs"):
        if invoice.get("quote", {}).get(field) != q[field]:
            errs.append(f"quote.{field} 与公式重算不一致")
    return {"valid": not errs, "reasons": errs, "expected_amount_usd": q["amount_usd"]}


# ---------------------------------------------------------------- 协商函
def outreach_letter(invoice: dict, bundle: dict, *, model_name: str,
                    claimant: str, contact: str) -> str:
    """生成上门协商函：事实 + 可验证证据 + 透明报价 + 纠错窗口 + 合规通道。"""
    vi = verify_invoice(invoice, bundle)
    if not vi["valid"]:
        raise ValueError(f"报价单未通过复算，拒绝发函：{vi['reasons']}")
    letter = claim_letter(bundle, model_name=model_name, claimant=claimant,
                          contact=contact, deadline_days=invoice["correction_days"])
    q = invoice["quote"]
    tail = f"""
## 五、许可报价（公开公式，可复算）

- 公式：`{q['formula']}`；参数：`{json.dumps(q['params'], ensure_ascii=False)}`
- 已验证命中 H = {q['H_confirmed_hits']}，独立文档 D = {q['D_unique_docs']}
- **许可费：USD {q['amount_usd']}**（发票号 `{invoice['invoice_id']}`）
- 报价单锚定证据包 SHA-256：`{invoice['bundle_sha256']}`

## 六、合规通道

若贵方确认或愿意达成许可，我方签发可公开验证的 `receipt-settle/1`「已清算」凭证，
可作为贵方训练数据来源合规的证明，避免后续争议。

{'- '.join(GUARDRAILS)}
"""
    out = letter + tail
    _assert_no_threat(out)
    return out


# ---------------------------------------------------------------- 升级阶梯
def open_escalation(invoice: dict, bundle: dict) -> dict:
    """开启一条升级记录（初始阶段 NOTICE）。每步留哈希和时间戳。"""
    vi = verify_invoice(invoice, bundle)
    if not vi["valid"]:
        raise ValueError(f"报价单无效，拒绝开启升级：{vi['reasons']}")
    now = _utcnow()
    return {
        "protocol": COLLECT_PROTOCOL,
        "invoice_id": invoice["invoice_id"],
        "bundle_sha256": invoice["bundle_sha256"],
        "stage": "NOTICE",
        "history": [{"stage": "NOTICE", "at": now,
                     "evidence_hash": bundle_sha256(bundle),
                     "note": "已发协商函，等待纠错窗口"}],
        "objection": False,
        "resolved": False,
    }


def advance_escalation(esc: dict, invoice: dict, bundle: dict,
                       *, objection: bool = False, resolved: bool = False,
                       now: str | None = None) -> dict:
    """按阶梯推进，禁止跳级；窗口未满或存在异议则拒绝推进到 BOARD。"""
    vi = verify_invoice(invoice, bundle)
    if not vi["valid"]:
        raise ValueError(f"报价单无效：{vi['reasons']}")
    if esc["resolved"] or resolved:
        esc["resolved"] = True
        return esc
    cur = esc["stage"]
    idx = STAGES.index(cur)
    if idx >= len(STAGES) - 1:
        return esc
    last_at = datetime.fromisoformat(esc["history"][-1]["at"])
    now_dt = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
    need = timedelta(days=STAGE_DAYS[cur])
    if now_dt - last_at < need:
        raise ValueError(f"{cur} 窗口未满（需 {STAGE_DAYS[cur]} 天），禁止升级")
    nxt = STAGES[idx + 1]
    if nxt == "BOARD" and objection:
        raise ValueError("存在未解决异议，禁止上公开榜单")
    esc["objection"] = objection
    esc["stage"] = nxt
    esc["history"].append({
        "stage": nxt, "at": now_dt.replace(microsecond=0).isoformat(),
        "evidence_hash": bundle_sha256(bundle),
        "note": {"REMINDER": "窗口满无异议，发催告",
                 "BOARD": "进入有限公开榜单（仅已验证项）",
                 "COUNSEL": "移交执业律师复核"}.get(nxt, ""),
    })
    return esc


def verify_escalation(esc: dict, invoice: dict, bundle: dict) -> dict:
    """校验升级链：哈希锚一致、阶段顺序合法、窗口满足。"""
    errs = []
    bsha = bundle_sha256(bundle)
    if not (esc.get("bundle_sha256") == invoice.get("bundle_sha256") == bsha):
        errs.append("升级链锚定哈希不一致")
    if esc.get("invoice_id") != invoice.get("invoice_id"):
        errs.append("invoice_id 不一致")
    stages = [h["stage"] for h in esc.get("history", [])]
    if stages != list(STAGES[:len(stages)]) or stages[-1] != esc.get("stage"):
        errs.append("升级阶段顺序非法")
    for k, h in enumerate(esc["history"]):
        if h.get("evidence_hash") != bsha:
            errs.append(f"history[{k}].evidence_hash 与证据包不一致")
    for a, b in zip(esc["history"], esc["history"][1:]):
        need = timedelta(days=STAGE_DAYS[a["stage"]])
        if datetime.fromisoformat(b["at"]) - datetime.fromisoformat(a["at"]) < need:
            errs.append(f"{a['stage']} 到 {b['stage']} 窗口未满")
    return {"valid": not errs, "reasons": errs}


# ---------------------------------------------------------------- 结算与分成
def settle(invoice: dict, bundle: dict, *, payer: str,
           amount_usd: float | None = None,
           license_terms: str = "非独占、不可转让的训练数据许可",
           settled_at: str | None = None) -> dict:
    """对方付款后签发「已清算」凭证（可公开验证）。金额默认取报价单。"""
    vi = verify_invoice(invoice, bundle)
    if not vi["valid"]:
        raise ValueError(f"报价单无效，拒绝结算：{vi['reasons']}")
    amt = invoice["quote"]["amount_usd"] if amount_usd is None else float(amount_usd)
    bsha = bundle_sha256(bundle)
    rec = {
        "protocol": SETTLE_PROTOCOL,
        "settlement_id": "RCT-SET-" + _sha({"i": invoice["invoice_id"], "p": payer, "a": amt})[:12],
        "invoice_id": invoice["invoice_id"],
        "bundle_sha256": bsha,
        "registry_root": bundle["registry_root"],
        "payer": payer,
        "amount_usd": round(amt, 2),
        "license_terms": license_terms,
        "settled_at": settled_at or _utcnow(),
        "status": "CLEARED",
    }
    return rec


def verify_settlement(rec: dict, invoice: dict, bundle: dict) -> dict:
    errs = []
    if rec.get("protocol") != SETTLE_PROTOCOL:
        errs.append("protocol 不匹配")
    if rec.get("status") != "CLEARED":
        errs.append("status 非 CLEARED")
    bsha = bundle_sha256(bundle)
    if not (rec.get("bundle_sha256") == invoice.get("bundle_sha256") == bsha):
        errs.append("bundle_sha256 锚不一致")
    if rec.get("invoice_id") != invoice.get("invoice_id"):
        errs.append("invoice_id 不一致")
    if rec.get("registry_root") != bundle.get("registry_root"):
        errs.append("registry_root 不一致")
    return {"valid": not errs, "reasons": errs}


def split(settlement: dict, *, author_share: float = DEFAULT_AUTHOR_SHARE,
          authors: list[str] | None = None) -> dict:
    """分成账本：作者拿 author_share，清算所拿其余。分配可复算。"""
    if not (0.0 <= author_share <= 1.0):
        raise ValueError("author_share 必须在 [0,1]")
    total = float(settlement["amount_usd"])
    author_total = round(total * author_share, 2)
    clearing = round(total - author_total, 2)
    authors = authors or ["registered-authors"]
    per = round(author_total / len(authors), 2)
    return {
        "settlement_id": settlement["settlement_id"],
        "gross_usd": round(total, 2),
        "author_share": author_share,
        "author_total_usd": author_total,
        "clearing_usd": clearing,
        "authors": authors,
        "per_author_usd": per,
        "formula": "author_total = gross * share; clearing = gross - author_total",
    }


# ---------------------------------------------------------------- 一键外联包
def outreach_packet(bundle: dict, invoice: dict, *, model_name: str,
                    claimant: str, contact: str) -> dict:
    """把发函所需的一切打包：协商函 + 报价单 + 证据包 + 验证指令 + 律师复核清单。"""
    letter = outreach_letter(invoice, bundle, model_name=model_name,
                             claimant=claimant, contact=contact)
    _assert_no_threat(letter)
    return {
        "letter_md": letter,
        "invoice": invoice,
        "bundle": bundle,
        "verify_command": "python -c \"import json,receipt_claim,collect; "
                          "b=json.load(open('bundle.json')); i=json.load(open('invoice.json')); "
                          "print(receipt_claim.verify_bundle(b), collect.verify_invoice(i,b))\"",
        "lawyer_checklist": [
            "核对训练数据合理使用 / TDM 例外在本法域的适用",
            "确认对照实验已排除 RAG / 用户输入 / 网页转载",
            "审查措辞无威胁、无未核实点名",
            "确认报价公式合理、与损失相称",
        ],
    }
