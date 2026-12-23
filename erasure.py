#!/usr/bin/env python3
"""erasure.py — 清洗即证据（Erasure-as-Evidence）引擎

口号：You can erase the mark. You cannot erase that you erased.
三层证据：L1 零宽诱饵 / L2 可见内容指纹 / L3 接收方风格标记。
判定：PRISTINE / STRIPPED / AMBIGUOUS / UNKNOWN（PARTIAL 死代码已删）。
R12 修复：exact 路多接收方冲突同样报 AMBIGUOUS，不再取 candidates[0] 张冠李戴。
"""
import argparse
import json
from pathlib import Path
import core
from core import (DISCLAIMER_ERASURE as DISCLAIMER, encode_canary as encode_decoy,
                  decode_canary as decode_decoy, strip_zero_width,
                  visible_fingerprint, robust_fingerprint, hamming, make_token, verify_chain)

ROOT = Path(__file__).parent
ISSUED_FILE = ROOT / ".erasure_issued.json"
CHAIN_FILE = ROOT / ".erasure_chain.json"


def _chain(): return core.get_store(CHAIN_FILE)
def _issued(): return core.get_store(ISSUED_FILE)


def recipient_marker(token: str) -> str:
    """L3 可见风格标记：由 token 末位派生 0~3 个尾随换行（仅 4 值，见 R11/R12）"""
    return "\n" * (int(token[-1], 16) % 4 if token else 0)


def load_issued() -> dict:
    return _issued().issued_dict()


def save_issued(d: dict):
    """兼容旧接口：仅用于外部直接传整表时（正常签发用 put_issued）"""
    st = _issued()
    st.path.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    st._sig = None


def append_chain(rec: dict):
    return _chain().append_chain(rec)


def reconcile(repair: bool = True) -> dict:
    """以证据链为事实源对账/修复 issued 库（R10 崩溃止血）"""
    return core.reconcile(CHAIN_FILE, ISSUED_FILE, repair=repair)


def issue(content: str, recipient: str) -> dict:
    token = make_token(recipient)
    marked = content + recipient_marker(token)
    vfp = visible_fingerprint(marked)
    rfp = robust_fingerprint(marked)
    watermark = encode_decoy(token)
    delivered = marked + watermark
    rec = append_chain({"event": "ISSUE", "token": token, "recipient": recipient,
                        "visible_fp": vfp, "robust_fp": rfp, "expected_decoys": 1})
    _issued().put_issued(token, {"recipient": recipient, "visible_fp": vfp,
                                 "robust_fp": rfp, "expected_decoys": 1,
                                 "ts": rec["ts"], "seq": rec["seq"]})
    return {"token": token, "visible_fp": vfp, "robust_fp": rfp,
            "delivered": delivered, "seq": rec["seq"]}


def inspect(text: str, readonly: bool = False) -> dict:
    """判定一份疑似泄露文本经历了什么。
    readonly=True：纯核验，不写 INSPECT 事件（解决 R18 副作用，幂等可重复）。
    默认 False 保持向后兼容。
    """
    decoys = decode_decoy(text)
    vfp = visible_fingerprint(text)
    rfp = robust_fingerprint(text)
    st = _issued()
    issued = st.issued_dict()

    # 第一路：exact 可见指纹反查（O(1) 哈希索引）
    candidates = st.by_vfp().get(vfp, [(tok, issued[tok], 0) for tok in ()])
    candidates = [(tok, issued[tok], 0) for tok, _ in candidates]
    match_mode = "exact"

    # exact 命中多接收方 → 拒绝指认（R12 修复，与 robust 路同构）
    ambiguous = None
    if candidates:
        rcpts = {r["recipient"] for _, r, _ in candidates}
        if len(rcpts) > 1:
            ambiguous = sorted(rcpts)
            match_mode = f"exact-AMBIGUOUS(候选={len(candidates)},接收方={len(rcpts)})"
            candidates = []
    else:
        near = st.near_rfp(rfp)  # 确定性 7 段 LSH，等价替代全表扫描
        if near:
            near.sort(key=lambda x: x[2])
            rcpts = {r["recipient"] for _, r, _ in near}
            if len(rcpts) > 1:
                ambiguous = sorted(rcpts)
                match_mode = f"robust-AMBIGUOUS(候选={len(near)},接收方={len(rcpts)})"
            else:
                candidates = near[:1]
                match_mode = f"robust(汉明距={near[0][2]})"

    if not candidates:
        if ambiguous:
            return {"verdict": "AMBIGUOUS", "label": "歧义 · 不足以锁定",
                    "detail": (f"指纹近邻/精确命中 {len(ambiguous)} 个不同接收方 {ambiguous}，"
                               f"无法唯一锁定泄露者，诚实报'无法判定'而非强行指认。"
                               f"证据强度：弱（不可用于指认）。"),
                    "decoys_found": decoys, "ambiguous_recipients": ambiguous,
                    "disclaimer": DISCLAIMER}
        return {"verdict": "UNKNOWN", "label": "无匹配签发记录",
                "detail": "可见指纹与鲁棒指纹均未命中：文本与交付物无关，或已被深度改写/重编码。",
                "decoys_found": decoys, "disclaimer": DISCLAIMER}

    tok, rec, dist = candidates[0]
    expected = rec.get("expected_decoys", 1)
    n = len(decoys)
    mode_note = "" if match_mode == "exact" else f"（经 {match_mode} 近邻匹配，非精确）"

    if n >= expected:
        verdict, label = "PRISTINE", "完好 · 未清洗"
        detail = f"诱饵水印仍在（{n}/{expected}），{match_mode} 命中签发记录。直接溯源至 {rec['recipient']}。"
    else:
        verdict, label = "STRIPPED", "清洗阳性 · 证据成立"
        strength = ("强（exact 指纹，可指认）" if match_mode == "exact"
                    else "弱（仅词频近邻，标识符改写可伪造，不可单独指认）")
        detail = (f"诱饵水印被全部抹除（0/{expected}），指纹命中签发记录{mode_note} → "
                  f"高度可能有人清洗过这份交付。{'精确' if match_mode=='exact' else '近邻'}锁定接收方 = {rec['recipient']}，"
                  f"签发于 {rec['ts']}（证据链 seq={rec['seq']}）。证据强度：{strength}。")

    if not readonly:
        append_chain({"event": "INSPECT", "verdict": verdict, "token": tok, "decoys_found": n,
                      "visible_fp": vfp, "match_mode": match_mode})
    return {"verdict": verdict, "label": label, "detail": detail,
            "token": tok, "recipient": rec["recipient"], "issued_ts": rec["ts"],
            "decoys_found": n, "decoys_expected": expected,
            "visible_fp": vfp, "robust_fp": rfp, "match_mode": match_mode,
            "disclaimer": DISCLAIMER}


def simulate():
    base = "// internal research artifact\nfunction demo(){ return 'seal-3802'; }\n"
    out = []
    a = issue(base, "ClaudeBot/1.0")
    r1 = inspect(a["delivered"])
    out.append({"attack": "原样泄露（未清洗）", "verdict": r1["verdict"], "recipient": r1.get("recipient"), "detail": r1["detail"]})
    b = issue(base, "curl/8.0 (伪装)")
    r2 = inspect(strip_zero_width(b["delivered"]))
    out.append({"attack": "抹除全部零宽字符再泄露", "verdict": r2["verdict"], "recipient": r2.get("recipient"), "detail": r2["detail"]})
    c = issue(base, "Claude-Web")
    r3 = inspect(strip_zero_width(c["delivered"]).replace("seal-3802", "seal-3803"))
    out.append({"attack": "抹除零宽 + 改写一个字符串", "verdict": r3["verdict"], "recipient": r3.get("recipient"), "detail": r3["detail"]})
    return {"scenarios": out, "chain_records": len(_chain().records()), "disclaimer": DISCLAIMER}


def main():
    ap = argparse.ArgumentParser(description="erasure — 清洗即证据引擎")
    ap.add_argument("cmd", choices=["issue", "inspect", "simulate", "reset"])
    ap.add_argument("--content", default="// internal research artifact\nfunction demo(){ return 'seal-3802'; }\n")
    ap.add_argument("--recipient", default="ClaudeBot/1.0")
    ap.add_argument("--text", default="")
    ap.add_argument("--readonly", action="store_true", help="核验但不写 INSPECT 事件")
    a = ap.parse_args()
    if a.cmd == "issue":
        r = issue(a.content, a.recipient)
        print(json.dumps({k: v for k, v in r.items() if k != "delivered"}, ensure_ascii=False, indent=2))
        print("\n[delivered repr]", repr(r["delivered"][-80:]))
    elif a.cmd == "inspect":
        p = Path(a.text)
        print(json.dumps(inspect(p.read_text(encoding="utf-8") if p.exists() else a.text, readonly=a.readonly), ensure_ascii=False, indent=2))
    elif a.cmd == "reset":
        ISSUED_FILE.unlink(missing_ok=True); CHAIN_FILE.unlink(missing_ok=True)
        print("reset done")
    else:
        print(json.dumps(simulate(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
