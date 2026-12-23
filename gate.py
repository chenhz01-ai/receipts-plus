#!/usr/bin/env python3
"""gate.py — 反 Anthropic 三层闸门（Verifiable Delivery Gate）

口号：A license is a sign. A gate is a decision.
三层：IDENTIFY 识别门 → DECIDE 策略门 → TRACE 溯源门。
所有编解码/指纹/存储收敛到 core.py；本模块只保留业务规则与 CLI。
"""
import argparse
import json
from pathlib import Path
import core
from core import (ZWSP, ZWNJ, ZWJ, DISCLAIMER_GATE as DISCLAIMER,
                  encode_canary, decode_canary, make_token)

ROOT = Path(__file__).parent
CHAIN_FILE = ROOT / ".evidence_chain.json"
ISSUED_FILE = ROOT / ".issued_canaries.json"

KNOWN_UA = ["claudeweb", "claude-user", "claudesearchbot", "claudebot",
            "anthropic-ai", "claude-code", "claude/1.", "anthropic"]
UA_SUBSTR = ["claude", "anthropic"]
KNOWN_IP_PREFIX = ["192.0.2.", "198.51.100."]  # RFC5737 文档示例段，非真实 Anthropic IP
BAD_BEHAVIOR = {"read_robots_then_bulk", "high_rate", "no_referer_bulk", "ignore_429"}


def _chain():
    return core.get_store(CHAIN_FILE)


def _issued():
    return core.get_store(ISSUED_FILE)


def identify(req: dict) -> dict:
    """多信号融合打分。req: ua, ip, headers(dict), behavior(list)"""
    signals, score = [], 0
    ua = (req.get("ua") or "").lower()
    ip = req.get("ip") or ""
    headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}
    behavior = req.get("behavior") or []

    for k in KNOWN_UA:
        if k in ua:
            signals.append(f"UA命中已知爬虫[{k}] +55"); score += 55; break
    else:
        for s in UA_SUBSTR:
            if s in ua:
                signals.append(f"UA含关键词[{s}] +35"); score += 35; break
        if not ua:
            signals.append("UA为空(可疑) +12"); score += 12

    for k, v in headers.items():
        if any(s in (k + " " + str(v)).lower() for s in UA_SUBSTR):
            signals.append(f"请求头泄露身份[{k}] +40"); score += 40; break

    if any(ip.startswith(p) for p in KNOWN_IP_PREFIX):
        signals.append(f"IP段命中情报库[{ip}] +45"); score += 45

    for b in behavior:
        if b in BAD_BEHAVIOR:
            signals.append(f"行为特征[{b}] +25"); score += 25

    score = min(100, score)
    confidence = round(min(0.99, 0.5 + score / 200 + len(signals) * 0.03), 2)
    return {"score": score, "confidence": confidence, "signals": signals}


def decide(ident: dict) -> dict:
    s = ident["score"]
    if s >= 70:
        return {"action": "DENY", "label": "拒绝 + 留证", "reason": f"risk={s} 高风险，直接拒绝并记录"}
    if s >= 30:
        return {"action": "HONEYPOT", "label": "蜜罐带毒", "reason": f"risk={s} 存疑，交付带指纹版本引诱"}
    return {"action": "SERVE", "label": "放行（仍带指纹）", "reason": f"risk={s} 低风险，正常交付但嵌 canary"}


def load_chain() -> list:
    return _chain().records()


def verify_chain() -> dict:
    return core.verify_chain(load_chain())


def append_evidence(req: dict, ident: dict, dec: dict, token: str) -> dict:
    rec = _chain().append_chain({
        "ua": req.get("ua", ""), "ip": req.get("ip", ""),
        "score": ident["score"], "action": dec["action"], "token": token,
    })
    _issued().put_issued(token, {
        "ua": req.get("ua", ""), "ip": req.get("ip", ""),
        "action": dec["action"], "ts": rec["ts"],
    })
    return rec


def cmd_check(req):
    ident = identify(req)
    return {"identify": ident, "decision": decide(ident), "disclaimer": DISCLAIMER}


_PAYLOAD = {
    "DENY": "[HTTP 403] 拒绝访问。本次拒绝已记入证据链。",
    "HONEYPOT": "// CANARY-TRAP: 此版本含唯一指纹，任何形式的再分发均可溯源\nfunction demo() { return 'poisoned-but-plausible'; }",
    "SERVE": "// public code\nfunction demo() { return 'clean'; }",
}


def cmd_deliver(req):
    ident = identify(req)
    dec = decide(ident)
    token = make_token(req.get("ua", "") + req.get("ip", ""))
    watermark = encode_canary(token)
    rec = append_evidence(req, ident, dec, token)
    payload = _PAYLOAD[dec["action"]] + watermark
    return {"decision": dec, "identify": ident, "token": token,
            "evidence_seq": rec["seq"], "payload_preview": payload[:160],
            "disclaimer": DISCLAIMER}


def cmd_verify(text_or_file: str):
    p = Path(text_or_file)
    text = p.read_text(encoding="utf-8") if p.exists() else text_or_file
    tokens = decode_canary(text)
    issued = _issued().issued_dict()
    missing = "未在签发库（可能是伪造或他人水印）"
    matches = [{"token": t, "issued_to": issued.get(t, missing)} for t in tokens]
    hit = any(m["issued_to"] != missing for m in matches)
    return {"canaries_found": tokens, "matches": matches,
            "verdict": "溯源命中" if hit else "无命中", "disclaimer": DISCLAIMER}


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
        out.append({"attack": a["name"], "score": r["identify"]["score"],
                    "confidence": r["identify"]["confidence"],
                    "action": r["decision"]["action"],
                    "signals": r["identify"]["signals"], "token": r["token"]})
    return {"scenarios": out, "chain": verify_chain(load_chain()), "disclaimer": DISCLAIMER}


def main():
    ap = argparse.ArgumentParser(description="gate — 反 Anthropic 三层闸门")
    ap.add_argument("cmd", choices=["check", "deliver", "verify", "chain", "simulate"])
    ap.add_argument("--ua", default=""); ap.add_argument("--ip", default="")
    ap.add_argument("--behavior", default=""); ap.add_argument("--text", default="")
    a = ap.parse_args()
    req = {"ua": a.ua, "ip": a.ip, "headers": {}, "behavior": [x for x in a.behavior.split(",") if x]}
    if a.cmd == "check": print(json.dumps(cmd_check(req), ensure_ascii=False, indent=2))
    elif a.cmd == "deliver": print(json.dumps(cmd_deliver(req), ensure_ascii=False, indent=2))
    elif a.cmd == "verify": print(json.dumps(cmd_verify(a.text), ensure_ascii=False, indent=2))
    elif a.cmd == "chain": print(json.dumps(verify_chain(load_chain()), ensure_ascii=False, indent=2))
    else: print(json.dumps(cmd_simulate(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
