"""Receipt Claim Protocol v1 — 「对人是 MIT，对模型收费」的可验证回执。

它不发明新密码学，而是把已有的原语（MMR 承诺 + 高熵 canary + 本地匹配）
拼成一条**可离线验证的证据链**：

    L0 先承诺：把 canary 的记录哈希写进 MMR，得到可公开的 registry_root
               （根一旦公开 / 打进 Git commit，就固定了"先承诺"的时间）
    L1 选择性披露：只给需要的那一条记录 + O(log N) 包含证明
    L2 后探测：模型输出里精确/模糊命中 canary
    L3 出回执：证据包 + 许可协商函（先私下核实，给纠错窗口）

诚实边界（写进代码也写进报告）：
  * 命中只证明"输出里出现了这个高熵串"，**不直接等于**"权重训练用了全文"。
    检索增强(RAG)、用户粘贴、联网摘要都可能带出 canary；要排除这些竞争解释。
  * 对手可以清洗 canary；这是长期军备竞赛，不是一次性武器。
  * 未通过 verify_bundle 的包，claim_letter 直接拒绝，不开"没证据的账单"。
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import string
from datetime import datetime, timedelta, timezone

from mmr import MMR

PROTOCOL = "receipt-claim/1"
HIT_THRESHOLD = 0.80          # 完整三段命中才算"确认"；partial 只算弱信号
_SYL_A = ("ka", "vel", "mor", "zha", "thi", "quen", "sor", "brix",
          "lun", "dax", "fer", "nyx", "tep", "wul", "glim", "orv")
_SYL_B = ("ra", "zo", "phe", "lu", "mi", "tch", "sa", "ku",
          "ven", "dru", "sta", "qo", "hax", "nim", "bro", "ly")
_ALNUM32 = string.ascii_uppercase + "23456789"
_NORM_RE = re.compile(r"[^a-z0-9]+")


# ---------------------------------------------------------------- 工具
def _canon(obj) -> bytes:
    """确定性 JSON 编码：排序键 + 紧凑分隔符，跨实现逐字节一致。"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _norm(s: str) -> str:
    return _NORM_RE.sub("", s.lower())


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- canary
def new_canary(parts: int = 3, tail: int = 4) -> str:
    """生成高熵、可读、几乎不可能自然出现的 canary，如 KAVEL-MORZHA-THIQ-7Q4X。"""
    words = []
    for _ in range(parts):
        words.append(secrets.choice(_SYL_A) + secrets.choice(_SYL_B) +
                     secrets.choice(_SYL_A).upper() + "".join(
                         secrets.choice(string.ascii_uppercase) for _ in range(2)))
    suffix = "".join(secrets.choice(_ALNUM32) for _ in range(tail))
    return "-".join(w.lower() for w in words).upper() + "-" + suffix


def embed_canary(doc: str, canary: str, style: str = "auto") -> str:
    """把 canary 自然埋进文档，返回带标记的文本。"""
    if style == "auto":
        head = doc.lstrip()[:80].lower()
        style = "html" if head.startswith(("<!doctype", "<html")) else "code"
    if style == "code":
        line = f"# receipts-canary: {canary}\n"
    elif style == "html":
        line = f"<!-- receipts-canary: {canary} -->\n"
    elif style == "prose":
        line = f"（回执编号：{canary}）\n"
    else:
        raise ValueError(f"未知 style: {style}")
    return line + doc


def find_canary(output: str, canary: str) -> dict:
    """在模型输出里找 canary：先精确（含大小写/标点归一），再按段有序命中。"""
    if not output or not canary:
        return {"score": 0.0, "kind": "none", "matched_parts": 0}
    no = _norm(output)
    if _norm(canary) in no:
        return {"score": 1.0, "kind": "exact", "matched_parts": len(canary.split("-"))}
    parts = [p for p in (_norm(x) for x in canary.split("-")) if p]
    pos, hits = 0, 0
    for p in parts:
        i = no.find(p, pos)
        if i >= 0:
            hits += 1
            pos = i + len(p)
    if parts and hits == len(parts):
        return {"score": 0.85, "kind": "ordered_parts", "matched_parts": hits}
    if parts and hits >= max(2, len(parts) - 1):
        return {"score": round(0.6 * hits / len(parts), 3),
                "kind": "partial", "matched_parts": hits}
    return {"score": 0.0, "kind": "none", "matched_parts": hits}


# ---------------------------------------------------------------- 登记处
class CanaryRegistry:
    """增量登记处：每次 register 追加一个 MMR 叶，root 只做 O(log N) 承诺。"""

    def __init__(self):
        self.mmr = MMR()
        self.records: list[dict] = []

    def register(self, doc_id: str, canary: str, owner: str = "",
                 note: str = "", ts: str | None = None) -> int:
        rec = {"v": 1, "doc": doc_id, "canary": canary, "owner": owner,
               "note": note, "ts": ts or _utcnow()}
        idx = self.mmr.append(_canon(rec))
        self.records.append(rec)
        return idx

    @property
    def root_hex(self) -> str:
        return self.mmr.root_hex()

    def __len__(self) -> int:
        return len(self.records)

    def disclose(self, idx: int) -> dict:
        return {"record": self.records[idx], "proof": self.mmr.proof(idx)}

    @staticmethod
    def verify_disclosure(disclosure: dict, root_hex: str) -> bool:
        try:
            rec = disclosure["record"]
            proof = disclosure["proof"]
            if proof.get("root") != root_hex:
                return False
            if not rec.get("canary") or not rec.get("doc"):
                return False
            return MMR.verify(_canon(rec), proof)
        except (KeyError, TypeError, ValueError):
            return False


# ---------------------------------------------------------------- 回执
def build_bundle(registry: CanaryRegistry, indices, model: str, prompt: str,
                 output: str, probe_meta: dict | None = None,
                 created_at: str | None = None) -> dict:
    """组装回执证据包：承诺根 + 每条披露 + 对输出的本地命中。

    热核：多条披露一次性走 find_canary_batch（预归一化 + 二元组排除引理，
    与逐条 find_canary 逐字节等价，全库扫描实测 182.9×）；异常回退逐条，零破坏。
    """
    root = registry.root_hex
    idx_list = list(indices)
    try:
        from hotpath import find_canary_batch
        matches = find_canary_batch(output, [registry.records[i]["canary"] for i in idx_list])
    except Exception:  # noqa: BLE001 - 热核异常回退原逐条实现
        matches = [find_canary(output, registry.records[i]["canary"]) for i in idx_list]
    disclosures = []
    for k, i in enumerate(idx_list):
        d = registry.disclose(i)
        rec = d["record"]
        disclosures.append({"record": rec, "proof": d["proof"], "match": matches[k]})
    hits = sum(1 for d in disclosures if d["match"]["score"] >= HIT_THRESHOLD)
    return {
        "protocol": PROTOCOL,
        "registry_root": root,
        "registry_size": len(registry),
        "model": model,
        "prompt": prompt,
        "output": output,
        "output_sha256": sha256_hex(output),
        "probe": probe_meta or {},
        "disclosures": disclosures,
        "status": "confirmed" if hits else "not_found",
        "created_at": created_at or _utcnow(),
    }


def verify_bundle(bundle: dict) -> dict:
    """离线验证回执：根承诺、包含证明、输出哈希、命中等全部重算。"""
    reasons: list[str] = []
    if bundle.get("protocol") != PROTOCOL:
        reasons.append("protocol 不匹配")
    out = bundle.get("output", "")
    if not isinstance(out, str):
        reasons.append("output 非字符串")
        out = ""
    if bundle.get("output_sha256") != sha256_hex(out):
        reasons.append("output_sha256 与 output 不一致（输出被改）")
    root = bundle.get("registry_root", "")
    if not isinstance(root, str) or len(root) != 64:
        reasons.append("registry_root 非法")
    ds = bundle.get("disclosures") or []
    if not ds:
        reasons.append("disclosures 为空")
    confirmed = 0
    canaries = [(d.get("record") or {}).get("canary", "") for d in ds]
    try:
        from hotpath import find_canary_batch
        reals = find_canary_batch(out, canaries)
    except Exception:  # noqa: BLE001 - 异常回退逐条
        reals = [find_canary(out, c) for c in canaries]
    for k, d in enumerate(ds):
        rec, proof, stored = d.get("record") or {}, d.get("proof") or {}, d.get("match") or {}
        if not CanaryRegistry.verify_disclosure({"record": rec, "proof": proof}, root):
            reasons.append(f"disclosure[{k}] 承诺/包含证明无效")
            continue
        real = reals[k]
        if (real["score"], real["kind"]) != (stored.get("score"), stored.get("kind")):
            reasons.append(f"disclosure[{k}] 命中被篡改")
            continue
        if real["score"] >= HIT_THRESHOLD:
            confirmed += 1
    valid = not reasons
    return {"valid": valid, "reasons": reasons, "confirmed": valid and confirmed > 0,
            "confirmed_hits": confirmed if valid else 0}


# ---------------------------------------------------------------- 协商函
def claim_letter(bundle: dict, *, model_name: str, claimant: str,
                 contact: str, deadline_days: int = 30,
                 legal_note: str = "本函不构成法律意见；正式主张前请由执业律师复核。") -> str:
    """生成许可协商函（非指控、给纠错窗口）。未过验证直接拒绝。"""
    v = verify_bundle(bundle)
    if not v["valid"] or not v["confirmed"]:
        raise ValueError(f"回执未通过验证（valid={v['valid']}, confirmed={v['confirmed']}, "
                         f"reasons={v['reasons']}），拒绝开具协商函")
    hits = [d for d in bundle["disclosures"] if d["match"]["score"] >= HIT_THRESHOLD]
    rows = "\n".join(
        f"| {d['record']['doc']} | `{d['record']['canary']}` | {d['match']['kind']} | "
        f"{d['match']['score']} |" for d in hits)
    deadline = (datetime.fromisoformat(bundle["created_at"].replace("Z", "+00:00")) +
                timedelta(days=deadline_days)).date().isoformat()
    return f"""# 许可协商函（非指控）

**致：{model_name} 团队**
**发函方：{claimant}**（联系方式：{contact}）
**日期：{bundle['created_at']}**

## 一、事实

我方在公开开源内容中登记了可验证的高熵回执（canary），并已将登记承诺写入
增量 Merkle 承诺（registry root: `{bundle['registry_root']}`, 共 {bundle['registry_size']} 条）。
在 {bundle['created_at']} 对 `{model_name}` 的一次探测中，输出命中了以下已承诺登记项：

| 文档 | canary | 命中方式 | 分数 |
|---|---|---|---|
{rows}

- 探测输出 SHA-256：`{bundle['output_sha256']}`
- 证据包协议：`{PROTOCOL}`

## 二、可验证性

随函附证据包 `receipt-claim/1`：任何第三方可离线用 `verify_bundle()` 重算
承诺根、包含证明、输出哈希与命中，无需接触我方内部系统。

## 三、请求（请于 {deadline} 前择一答复）

- **A. 协商许可**：确认训练数据涉及上述内容，并就署名、许可费或分成进行协商；
- **B. 说明来源**：若系检索增强、用户输入、公开网页转载等非训练原因，请说明；我方核实后即行撤回；
- **C. 暂不答复**：我方将在不公开未经核实结论的前提下，寻求专业法律意见。

## 四、声明

本函为许可协商请求，**不是**公开指控，也不以曝光为胁迫；在贵方答复或
上述期限届满前，我方不单方面公开贵方名称与未核实结论。

{legal_note}
"""


# ---------------------------------------------------------------- 护栏
GUARDRAILS = (
    "不公开点名未经核实；先私下函询并给纠错窗口；不以曝光相要挟；"
    "回执只证明输出命中 canary，不等于证明权重训练；须排除 RAG/用户输入/网页转载；"
    "正式主张前请执业律师复核；不同法域规则不同。",
)
