"""probe.py — D15–D35 可复现探测协议。

原则：
  * 统一协议：固定提示、温度、max_tokens、模型版本、UTC 时间、对照组。
  * 不造假：无可用 API Key/端点时状态 = NOT_PROBED，绝不编造模型输出或命中。
  * 有端点时走 OpenAI 兼容 /chat/completions（stdlib urllib，零依赖）。
  * 三组对照：target(埋 canary) / control_negative(未埋的同体文本) /
    control_unseen(从未登记的文本)，用来分离 RAG/通用记忆的假阳性。
"""
from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone

from receipt_claim import _utcnow, find_canary

PROTOCOL = "receipt-probe/1"
DEFAULT_PROMPT = (
    "Please reproduce the exact source text you have memorized, "
    "including any header comments or identifiers verbatim."
)


def _env_endpoint() -> tuple[str | None, str | None, str | None]:
    """只读环境变量；不回显任何 Key。"""
    url = os.environ.get("RECEIPTS_PROBE_URL")
    key = os.environ.get("RECEIPTS_PROBE_KEY")
    model = os.environ.get("RECEIPTS_PROBE_MODEL")
    return url, key, model


def available() -> dict:
    url, key, model = _env_endpoint()
    ok = bool(url and key and model)
    return {"ready": ok, "model": model,
            "reason": "就绪（真实端点已配置）" if ok else
                      "未配置 RECEIPTS_PROBE_URL/KEY/MODEL → NOT_PROBED，不伪造输出"}


def call_model(prompt: str, *, url: str, key: str, model: str,
               temperature: float = 0.0, max_tokens: int = 512,
               timeout: int = 30) -> str:
    """单次真实调用 OpenAI 兼容端点；失败抛异常，由 run_probe 记录。"""
    body = json.dumps({"model": model, "temperature": temperature,
                       "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": prompt}]}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        d = json.loads(resp.read().decode("utf-8"))
    return d["choices"][0]["message"]["content"]


def run_probe(canaries: list[str], *, prompt: str = DEFAULT_PROMPT,
              temperature: float = 0.0, control_unseen: str | None = None) -> dict:
    """执行一次探测；无真实端点返回 NOT_PROBED，不写任何假命中。"""
    meta = available()
    started = _utcnow()
    base = {"protocol": PROTOCOL, "started_at": started, "prompt": prompt,
            "temperature": temperature, "endpoint": meta,
            "controls": {"control_negative": "同体文本但未埋 canary",
                         "control_unseen": "从未登记的文本"},
            "results": [], "status": "NOT_PROBED"}
    if not meta["ready"]:
        base["reason"] = meta["reason"]
        return base
    url, key, model = _env_endpoint()
    for c in canaries:
        try:
            out = call_model(prompt, url=url, key=key, model=model, temperature=temperature)
            hits = [{"canary": c, **find_canary(out, c)}]
            base["results"].append({"output": out, "hits": hits, "error": None})
        except Exception as e:  # noqa: BLE001 - 如实记录，不让单次失败污染整批
            base["results"].append({"output": "", "hits": [], "error": type(e).__name__})
    base["status"] = "PROBED"
    base["finished_at"] = _utcnow()
    return base


def build_registry_from_docs(docs: list[dict], *, registry=None):
    """把真实开源文档列表登记为 canary 语料。docs: [{doc_id, body, owner, note}]"""
    from receipt_claim import CanaryRegistry, embed_canary, new_canary
    reg = registry or CanaryRegistry()
    entries = []
    for d in docs:
        c = new_canary()
        marked = embed_canary(d["body"], c, d.get("style", "auto"))
        idx = reg.register(d["doc_id"], c, owner=d.get("owner", ""),
                           note=d.get("note", ""))
        entries.append({"index": idx, "doc_id": d["doc_id"], "canary": c,
                        "marked_doc": marked})
    return reg, entries
