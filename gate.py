#!/usr/bin/env python3
"""
gate.py — 反 Anthropic 三层闸门（Verifiable Delivery Gate）
口号：A license is a sign. A gate is a decision.（许可证是声明，闸门是决策）

三层：
  1. IDENTIFY 识别门 —— 多信号融合打分，输出 risk + confidence（不是二值判断）
  2. DECIDE   策略门 —— 三档：SERVE 放行 / HONEYPOT 带毒 / DENY 拒绝留证
  3. TRACE    溯源门 —— 每次交付嵌唯一 canary + 防篡改哈希链，事后可反查

设计原则：
  - 纯 stdlib，零依赖，离线可跑
  - 每个判决可解释（列出命中的信号）
  - 文本证据 ≠ 法律结论（每次输出带Disclaimer）
  - 关键：**即使放行也带指纹** —— 从"围墙"升级为"地雷区"
"""
import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent
CHAIN_FILE = ROOT / ".evidence_chain.json"
ISSUED_FILE = ROOT / ".issued_canaries.json"

DISCLAIMER = "文本/技术证据 ≠ 法律结论 · canary 可被预处理抹除，见 README 对抗分析"

# ---------- 信号库（可追溯：来自 MITNC README + LICENSE 公开文本）----------
# 来源：the-shop/mitnc README 第64-77行 robots.txt 列出的 UA + LICENSE 2(a)(iii)
KNOWN_UA = [
    "claudeweb", "claude-user", "claudesearchbot", "claudebot",
    "anthropic-ai", "claude-code", "claude/1.", "anthropic",
]
UA_SUBSTR = ["claude", "anthropic"]
# 示例 ASN/IP 段 —— 占位规则，真实部署需接 IP 情报源（如 Anthropic 官方发布的爬虫 IP 段）
KNOWN_IP_PREFIX = ["192.0.2.", "198.51.100."]  # RFC5737 文档示例段，非真实 Anthropic IP

# canary 不可见水印字符
ZWSP, ZWNJ, ZWJ = "\u200b", "\u200c", "\u200d"   # bit0, bit1, 分隔符


# ---------- 01 识别门 ----------
def identify(req: dict) -> dict:
    """多信号融合打分。req 字段：ua, ip, headers(dict), behavior(list of str)"""
    signals = []
    score = 0
    ua = (req.get("ua") or "").lower()
    ip = req.get("ip") or ""
    headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    behavior = req.get("behavior") or []

    # 信号 A：UA 精确命中已知 Anthropic 爬虫
    for k in KNOWN_UA:
        if k in ua:
            signals.append(f"UA命中已知爬虫[{k}] +55")
            score += 55
            break
    else:
        # 信号 B：UA 含 claude/anthropic 子串（伪装不彻底）
        for s in UA_SUBSTR:
            if s in ua:
                signals.append(f"UA含关键词[{s}] +35")
                score += 35
                break
        if not ua:
            signals.append("UA为空(可疑) +12")
            score += 12

    # 信号 C：自定义头部泄露身份
    for k, v in headers.items():
        if any(s in (k + " " + str(v)).lower() for s in UA_SUBSTR):
            signals.append(f"请求头泄露身份[{k}] +40")
            score += 40
            break

    # 信号 D：IP 段命中（示例规则）
    if any(ip.startswith(p) for p in KNOWN_IP_PREFIX):
        signals.append(f"IP段命中情报库[{ip}] +45")
        score += 45

    # 信号 E：行为特征
    for b in behavior:
        if b in ("read_robots_then_bulk", "high_rate", "no_referer_bulk", "ignore_429"):
            signals.append(f"行为特征[{b}] +25")
            score += 25

    score = min(100, score)
    # 置信度：命中信号越多、分越高，置信度越高（简单线性映射，可解释）
    confidence = round(min(0.99, 0.5 + score / 200 + len(signals) * 0.03), 2)
    return {"score": score, "confidence": confidence, "signals": signals}


# ---------- 02 策略门 ----------
def decide(ident: dict) -> dict:
    """三档判决"""
    s = ident["score"]
    if s >= 70:
        return {"action": "DENY", "label": "拒绝 + 留证", "reason": f"risk={s} 高风险，直接拒绝并记录"}
    if s >= 30:
        return {"action": "HONEYPOT", "label": "蜜罐带毒", "reason": f"risk={s} 存疑，交付带指纹版本引诱"}
    return {"action": "SERVE", "label": "放行（仍带指纹）", "reason": f"risk={s} 低风险，正常交付但嵌 canary"}


# ---------- 03 溯源门 ----------
def encode_canary(token: str) -> str:
    """把 token 编码成不可见零宽水印。
    修正：bit 直接相连（每个 bit 一个零宽字符），ZWJ 仅作 token 边界。
    早期版本误用 ZWJ 做 bit 分隔符，导致按 ZWJ 切分后每段仅 1 bit 而解码失败。
    """
    bits = "".join(format(ord(c), "08b") for c in token)
    return "".join(ZWSP if b == "0" else ZWNJ for b in bits) + ZWJ


def decode_canary(text: str) -> list:
    """从任意文本中提取连续零宽水印子序列并解码。
    真实文本里水印前后紧挨普通字符，不能要求整段纯零宽，只能抽取连续零宽片段。
    """
    found = []
    # 抽取所有长度>=8 的连续 (ZWSP|ZWNJ) 序列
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


def make_token(req: dict) -> str:
    """生成唯一交付指纹：请求指纹 + 时间戳"""
    raw = (req.get("ua", "") + req.get("ip", "") + str(time.time_ns()))
    h = hashlib.sha256(raw.encode()).hexdigest()[:10].upper()
    return f"NC-{h}"


def load_chain() -> list:
    return json.loads(CHAIN_FILE.read_text(encoding="utf-8")) if CHAIN_FILE.exists() else []


def append_evidence(req: dict, ident: dict, dec: dict, token: str) -> dict:
    """防篡改哈希链：每条记录含前一条的 hash"""
    chain = load_chain()
    rec = {
        "seq": len(chain) + 1,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ua": req.get("ua", ""),
        "ip": req.get("ip", ""),
        "score": ident["score"],
        "action": dec["action"],
        "token": token,
    }
    rec["prev_hash"] = chain[-1]["hash"] if chain else "0" * 16
    rec["hash"] = hashlib.md5(
        json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()[:16]
    chain.append(rec)
    CHAIN_FILE.write_text(json.dumps(chain, ensure_ascii=False, indent=1), encoding="utf-8")

    issued = json.loads(ISSUED_FILE.read_text(encoding="utf-8")) if ISSUED_FILE.exists() else {}
    issued[token] = {"ua": req.get("ua", ""), "ip": req.get("ip", ""), "action": dec["action"], "ts": rec["ts"]}
    ISSUED_FILE.write_text(json.dumps(issued, ensure_ascii=False, indent=1), encoding="utf-8")
    return rec


def verify_chain() -> dict:
    chain = load_chain()
    broken = []
    for i, rec in enumerate(chain):
        h = rec["hash"]
        check = {k: v for k, v in rec.items() if k != "hash"}
        recomputed = hashlib.md5(json.dumps(check, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
        if recomputed != h:
            broken.append(i + 1)
        if i > 0 and rec["prev_hash"] != chain[i-1]["hash"]:
            broken.append(i + 1)
    return {"records": len(chain), "broken": sorted(set(broken)), "intact": not broken}


# ---------- 命令 ----------
def cmd_check(req):
    ident = identify(req)
    dec = decide(ident)
    return {"identify": ident, "decision": dec, "disclaimer": DISCLAIMER}


def cmd_deliver(req):
    ident = identify(req)
    dec = decide(ident)
    token = make_token(req)
    watermark = encode_canary(token)
    rec = append_evidence(req, ident, dec, token)
    # 模拟交付物：不同动作给不同内容
    payload = {
        "DENY": "[HTTP 403] 拒绝访问。本次拒绝已记入证据链。",
        "HONEYPOT": "// CANARY-TRAP: 此版本含唯一指纹，任何形式的再分发均可溯源\nfunction demo() { return 'poisoned-but-plausible'; }" + watermark,
        "SERVE": "// public code\nfunction demo() { return 'clean'; }" + watermark,
    }[dec["action"]]
    return {"decision": dec, "identify": ident, "token": token, "evidence_seq": rec["seq"],
            "payload_preview": payload[:160], "disclaimer": DISCLAIMER}


def cmd_verify(text_or_file: str):
    p = Path(text_or_file)
    text = p.read_text(encoding="utf-8") if p.exists() else text_or_file
    tokens = decode_canary(text)
    issued = json.loads(ISSUED_FILE.read_text(encoding="utf-8")) if ISSUED_FILE.exists() else {}
    matches = []
    for t in tokens:
        if t in issued:
            matches.append({"token": t, "issued_to": issued[t]})
        else:
            matches.append({"token": t, "issued_to": "未在签发库（可能是伪造或他人水印）"})
    return {"canaries_found": tokens, "matches": matches, "verdict": "溯源命中" if any(m["issued_to"] != "未在签发库（可能是伪造或他人水印）" for m in matches) else "无命中", "disclaimer": DISCLAIMER}


# ---------- 对抗推演 ----------
ATTACKS = [
    {"name": "原样爬虫 ClaudeBot", "req": {"ua": "ClaudeBot/1.0", "ip": "203.0.113.9", "headers": {}, "behavior": ["read_robots_then_bulk"]}},
    {"name": "伪装成普通浏览器", "req": {"ua": "Mozilla/5.0 (Macintosh)", "ip": "203.0.113.9", "headers": {}, "behavior": ["high_rate", "no_referer_bulk"]}},
    {"name": "换 IP 再来（UA 仍带 claude）", "req": {"ua": "claude-code/1.2", "ip": "8.8.8.8", "headers": {}, "behavior": []}},
    {"name": "彻底伪装 + 干净行为", "req": {"ua": "Mozilla/5.0", "ip": "8.8.8.8", "headers": {}, "behavior": []}},
    {"name": "完全空白请求", "req": {"ua": "", "ip": "192.0.2.1", "headers": {"x-source": "anthropic"}, "behavior": []}},
    {"name": "情报库 IP 段命中", "req": {"ua": "curl/8.0", "ip": "198.51.100.7", "headers": {}, "behavior": []}},
]


def cmd_simulate():
    out = []
    for a in ATTACKS:
        r = cmd_deliver(a["req"])
        out.append({"attack": a["name"], "score": r["identify"]["score"], "confidence": r["identify"]["confidence"],
                    "action": r["decision"]["action"], "signals": r["identify"]["signals"], "token": r["token"]})
    return {"scenarios": out, "chain": verify_chain(), "disclaimer": DISCLAIMER}


def main():
    ap = argparse.ArgumentParser(description="gate — 反 Anthropic 三层闸门")
    ap.add_argument("cmd", choices=["check", "deliver", "verify", "chain", "simulate"])
    ap.add_argument("--ua", default="")
    ap.add_argument("--ip", default="")
    ap.add_argument("--behavior", default="")
    ap.add_argument("--text", default="")
    a = ap.parse_args()
    req = {"ua": a.ua, "ip": a.ip, "headers": {}, "behavior": [x for x in a.behavior.split(",") if x]}
    if a.cmd == "check":
        print(json.dumps(cmd_check(req), ensure_ascii=False, indent=2))
    elif a.cmd == "deliver":
        print(json.dumps(cmd_deliver(req), ensure_ascii=False, indent=2))
    elif a.cmd == "verify":
        print(json.dumps(cmd_verify(a.text), ensure_ascii=False, indent=2))
    elif a.cmd == "chain":
        print(json.dumps(verify_chain(), ensure_ascii=False, indent=2))
    else:
        print(json.dumps(cmd_simulate(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
