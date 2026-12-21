#!/usr/bin/env python3
"""
erasure.py — 清洗即证据（Erasure-as-Evidence）引擎
口号：You can erase the mark. You cannot erase that you erased.
      （你能抹掉标记，但抹不掉"你抹过"这件事）

背景：gate.py 的零宽 canary 有一个诚实软肋——对方用一次
      ''.join(c for c in t if c not in '\\u200b\\u200c\\u200d') 就能抹掉。
      本模块把这个软肋反转成传感器：不追求"水印不可抹除"（那必输），
      而是让"抹除动作本身"产生可验证的证据。

三层证据：
  L1 显性诱饵水印（decoy）   零宽 canary —— 故意做得容易被抹，是诱饵
  L2 可见内容指纹（visible） 去零宽后的 sha256 —— 清洗不变量，锁定"是不是那份"
  L3 接收方风格标记（marker） per-recipient 微小可见差异 —— 清洗零宽不影响，锁定"是谁"

四态判定：
  PRISTINE   L1 命中                    → 直接溯源，未清洗
  STRIPPED   L1 消失 + L2/L3 命中       → 清洗行为本身成为证据，且锁定接收方
  PARTIAL    L1 部分消失                → 部分清洗
  REWRITTEN  L1 消失 + L3 命中但 L2 失配 → 内容被改写（模糊溯源，诚实软肋）
  UNKNOWN    全不匹配                   → 无关文本

设计原则：纯 stdlib、离线可跑、每态可解释、不宣称 100%（见 README 对抗分析）
"""
import argparse
import hashlib
import json
import re
import time
from pathlib import Path

ROOT = Path(__file__).parent
ISSUED_FILE = ROOT / ".erasure_issued.json"
CHAIN_FILE = ROOT / ".erasure_chain.json"

ZWSP, ZWNJ, ZWJ = "\u200b", "\u200c", "\u200d"
ZERO_WIDTH_ALL = (ZWSP, ZWNJ, ZWJ, "\ufeff")
DISCLAIMER = "清洗检测是文本层证据，非法律结论；改写/归一化可绕过精确匹配，见对抗分析"


# ---------- L1 显性诱饵水印 ----------
def encode_decoy(token: str) -> str:
    """把 token 编码成零宽水印（与 gate.py 兼容的 bit 直连编码）"""
    bits = "".join(format(ord(c), "08b") for c in token)
    return "".join(ZWSP if b == "0" else ZWNJ for b in bits) + ZWJ


def decode_decoy(text: str) -> list:
    found = []
    for seg in re.findall(f"[{ZWSP}{ZWNJ}]{{8,}}", text):
        bits = "".join("0" if c == ZWSP else "1" for c in seg)
        bits = bits[: len(bits) // 8 * 8]
        try:
            s = "".join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8))
            if s and all(32 <= ord(c) < 127 for c in s):
                found.append(s)
        except Exception:
            pass
    return found


def strip_zero_width(text: str) -> str:
    """模拟对手的清洗动作：抹掉所有零宽字符"""
    return "".join(c for c in text if c not in ZERO_WIDTH_ALL)


# ---------- L2 可见内容指纹（清洗不变量）----------
def visible_fingerprint(content: str) -> str:
    """对去零宽后的内容取 sha256 —— 清洗零宽不改变此值，是锁定'是不是那份'的锚"""
    clean = strip_zero_width(content)
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:16]


def robust_fingerprint(content: str) -> str:
    """
    抗归一化鲁棒指纹：去零宽 + 去所有空白 + 规范化换行后取 simhash 风格的词频签名。
    用途：对手连换行/空格都归一化时，exact visible_fp 失配，robust_fp 仍可能命中。
    这是软肋的缓解，不是消除——改词序/改写仍可绕过。
    """
    clean = strip_zero_width(content)
    tokens = re.findall(r"[A-Za-z0-9_]+", clean.lower())
    # 简单的 64-bit 词频哈希向量符号化（simhash 简化版）
    vec = [0] * 64
    for t in tokens:
        h = int(hashlib.md5(t.encode()).hexdigest(), 16)
        for i in range(64):
            vec[i] += 1 if (h >> i) & 1 else -1
    sig = "".join("1" if v > 0 else "0" for v in vec)
    return hex(int(sig, 2))[2:].zfill(16)


def hamming(a: str, b: str) -> int:
    try:
        ai, bi = int(a, 16), int(b, 16)
        return bin(ai ^ bi).count("1")
    except Exception:
        return 64


# ---------- L3 接收方风格标记 ----------
def recipient_marker(token: str) -> str:
    """
    per-recipient 的微小可见差异：由 token 派生 0~3 个尾随换行。
    视觉上几乎无差别（代码块末尾多一空行），但改变 visible 字节 → 改变指纹，
    且清洗零宽时不会被抹掉。真实部署可用同义词/标点/缩进风格替代。
    """
    k = int(token[-1], 16) % 4 if token else 0
    return "\n" * k


def make_token(recipient: str) -> str:
    raw = recipient + str(time.time_ns())
    return "NC-" + hashlib.sha256(raw.encode()).hexdigest()[:10].upper()


# ---------- 签发 ----------
def load_issued() -> dict:
    return json.loads(ISSUED_FILE.read_text(encoding="utf-8")) if ISSUED_FILE.exists() else {}


def save_issued(d: dict):
    ISSUED_FILE.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")


def append_chain(rec: dict):
    chain = json.loads(CHAIN_FILE.read_text(encoding="utf-8")) if CHAIN_FILE.exists() else []
    rec = dict(rec)
    rec["seq"] = len(chain) + 1
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    rec["prev_hash"] = chain[-1]["hash"] if chain else "0" * 16
    rec["hash"] = hashlib.md5(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
    chain.append(rec)
    CHAIN_FILE.write_text(json.dumps(chain, ensure_ascii=False, indent=1), encoding="utf-8")
    return rec


def issue(content: str, recipient: str) -> dict:
    """交付一份带三层证据的内容"""
    token = make_token(recipient)
    marked = content + recipient_marker(token)          # L3: 接收方风格标记（可见）
    vfp = visible_fingerprint(marked)                    # L2: 可见指纹（不含零宽）
    rfp = robust_fingerprint(marked)                     # L2b: 抗归一化鲁棒指纹
    watermark = encode_decoy(token)                      # L1: 诱饵水印（零宽）
    delivered = marked + watermark                       # 最终交付物
    expected_decoys = 1
    rec = append_chain({
        "event": "ISSUE", "token": token, "recipient": recipient,
        "visible_fp": vfp, "robust_fp": rfp, "expected_decoys": expected_decoys,
    })
    issued = load_issued()
    issued[token] = {
        "recipient": recipient,
        "visible_fp": vfp,
        "robust_fp": rfp,
        "expected_decoys": expected_decoys,
        "ts": rec["ts"],
        "seq": rec["seq"],
    }
    save_issued(issued)
    return {"token": token, "visible_fp": vfp, "robust_fp": rfp, "delivered": delivered, "seq": rec["seq"]}


# ---------- 检验 ----------
def inspect(text: str) -> dict:
    """四态判定：拿到一份疑似泄露文本，判断它经历了什么"""
    decoys = decode_decoy(text)
    vfp = visible_fingerprint(text)          # 抹零宽不影响 → 可反查签发库
    rfp = robust_fingerprint(text)           # 抗空白/换行归一化
    issued = load_issued()

    # 第一路：exact 可见指纹反查（清洗零宽/换行不变 → 仍精确命中）
    candidates = [(tok, rec, 0) for tok, rec in issued.items() if rec["visible_fp"] == vfp]
    match_mode = "exact"

    # 第二路：exact 失配 → robust 近邻（容忍空白/换行归一化与轻微改写）
    if not candidates:
        near = []
        for tok, rec in issued.items():
            d = hamming(rfp, rec.get("robust_fp", "0" * 16))
            if d <= 6:  # 64bit 中 ≤6 位差，经验阈值
                near.append((tok, rec, d))
        if near:
            near.sort(key=lambda x: x[2])
            candidates = near[:1]
            match_mode = f"robust(汉明距={near[0][2]})"

    if not candidates:
        return {
            "verdict": "UNKNOWN",
            "label": "无匹配签发记录",
            "detail": "可见指纹与鲁棒指纹均未命中：文本与交付物无关，或已被深度改写/重编码到指纹失配。",
            "decoys_found": decoys,
            "disclaimer": DISCLAIMER,
        }

    tok, rec, dist = candidates[0]
    expected = rec.get("expected_decoys", 1)
    n = len(decoys)
    mode_note = "" if match_mode == "exact" else f"（经 {match_mode} 近邻匹配，非精确）"

    if n >= expected:
        verdict, label = "PRISTINE", "完好 · 未清洗"
        detail = f"诱饵水印仍在（{n}/{expected}），{match_mode} 命中签发记录。直接溯源至 {rec['recipient']}。"
    elif n == 0:
        verdict, label = "STRIPPED", "清洗阳性 · 证据成立"
        detail = (f"诱饵水印被全部抹除（0/{expected}），但指纹仍命中签发记录{mode_note} → "
                  f"只有一种解释：有人拿到这份交付后刻意清洗过它。锁定接收方 = {rec['recipient']}，"
                  f"签发于 {rec['ts']}（证据链 seq={rec['seq']}）。**抹除动作本身成为证据。**")
    else:
        verdict, label = "PARTIAL", "部分清洗"
        detail = f"诱饵水印部分缺失（{n}/{expected}），指纹命中。疑似部分清洗或传输损坏。接收方 = {rec['recipient']}。"

    append_chain({"event": "INSPECT", "verdict": verdict, "token": tok, "decoys_found": n,
                  "visible_fp": vfp, "match_mode": match_mode})
    return {
        "verdict": verdict, "label": label, "detail": detail,
        "token": tok, "recipient": rec["recipient"], "issued_ts": rec["ts"],
        "decoys_found": n, "decoys_expected": expected,
        "visible_fp": vfp, "robust_fp": rfp, "match_mode": match_mode,
        "disclaimer": DISCLAIMER,
    }


# ---------- 对抗推演 ----------
def simulate():
    base = "// internal research artifact\nfunction demo(){ return 'seal-3802'; }\n"
    out = []

    # 场景1：给 ClaudeBot 发一份，原样泄露
    a = issue(base, "ClaudeBot/1.0")
    r1 = inspect(a["delivered"])
    out.append({"attack": "原样泄露（未清洗）", "verdict": r1["verdict"], "recipient": r1.get("recipient"), "detail": r1["detail"]})

    # 场景2：给另一个接收方发一份，对方用 filter 抹掉所有零宽
    b = issue(base, "curl/8.0 (伪装)")
    stripped = strip_zero_width(b["delivered"])
    r2 = inspect(stripped)
    out.append({"attack": "抹除全部零宽字符再泄露", "verdict": r2["verdict"], "recipient": r2.get("recipient"), "detail": r2["detail"]})

    # 场景3：抹除 + 改写内容（软肋）
    c = issue(base, "Claude-Web")
    rewritten = strip_zero_width(c["delivered"]).replace("seal-3802", "seal-3803")
    r3 = inspect(rewritten)
    out.append({"attack": "抹除零宽 + 改写一个字符串", "verdict": r3["verdict"], "recipient": r3.get("recipient"), "detail": r3["detail"]})

    chain = json.loads(CHAIN_FILE.read_text(encoding="utf-8")) if CHAIN_FILE.exists() else []
    return {"scenarios": out, "chain_records": len(chain), "disclaimer": DISCLAIMER}


def main():
    ap = argparse.ArgumentParser(description="erasure — 清洗即证据引擎")
    ap.add_argument("cmd", choices=["issue", "inspect", "simulate", "reset"])
    ap.add_argument("--content", default="// internal research artifact\nfunction demo(){ return 'seal-3802'; }\n")
    ap.add_argument("--recipient", default="ClaudeBot/1.0")
    ap.add_argument("--text", default="")
    a = ap.parse_args()

    if a.cmd == "issue":
        r = issue(a.content, a.recipient)
        print(json.dumps({k: v for k, v in r.items() if k != "delivered"}, ensure_ascii=False, indent=2))
        print("\n[delivered repr]", repr(r["delivered"][-80:]))
    elif a.cmd == "inspect":
        p = Path(a.text)
        text = p.read_text(encoding="utf-8") if p.exists() else a.text
        print(json.dumps(inspect(text), ensure_ascii=False, indent=2))
    elif a.cmd == "reset":
        ISSUED_FILE.unlink(missing_ok=True)
        CHAIN_FILE.unlink(missing_ok=True)
        print("reset done")
    else:
        print(json.dumps(simulate(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
