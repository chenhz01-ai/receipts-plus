"""provenance/1 端到端演示 + 源码洗白对抗评测。

回答一个问题：把一段精密程序改头换面（改名/加注释/重排/加死代码），
「贴在文件上的哈希」全军覆没时，「长在 AST 骨架里的痕迹」还能不能认出来？
"""
from __future__ import annotations

import ast
import hashlib
import json
import random
from pathlib import Path

import provenance as pv

# 一段模拟「精密程序」：包含核心常数、算子结构、多阶段控制流
SAMPLE = '''\
"""Precision kernel: deterministic bounded relaxation."""
import math

def calibrate(signal, gain=0.5, eps=1e-6):
    total = 0.0
    for i, x in enumerate(signal):
        if x <= eps:
            continue
        w = math.log1p(x) * gain
        total += w / (1.0 + abs(i - 3))
    return total / max(len(signal), 1)

def stabilize(rows, threshold=7):
    acc = []
    for row in rows:
        score = calibrate(row)
        if score > threshold and len(row) >= 4:
            acc.append((score, row[0]))
        elif score < 0:
            acc.append((-score, -1))
    return sorted(acc, key=lambda p: p[0], reverse=True)
'''


class _Renamer(ast.NodeTransformer):
    def __init__(self):
        self.m = {}
        self.n = 0

    def name(self, old):
        if old not in self.m:
            self.m[old] = f"v{self.n}"
            self.n += 1
        return self.m[old]

    def visit_Name(self, node):
        node.id = self.name(node.id)
        return node

    def visit_arg(self, node):
        node.arg = self.name(node.arg)
        return node

    def visit_FunctionDef(self, node):
        node.name = self.name(node.name)
        self.generic_visit(node)
        return node

    def visit_Attribute(self, node):
        self.generic_visit(node)
        return node


def launder_rename(src: str) -> str:
    tree = _Renamer().visit(ast.parse(src))
    return ast.unparse(tree)


def launder_comments(src: str) -> str:
    out = ["# laundered header", ""]
    for i, ln in enumerate(src.splitlines()):
        indent = ln[:len(ln) - len(ln.lstrip())]
        if i % 3 == 0:
            out.append(indent + "# spacing")
        out.append(ln + ("  # trailing" if i % 4 == 0 else ""))
    return "\n".join(out)


def launder_reorder(src: str) -> str:
    tree = ast.parse(src)
    body = tree.body
    headers = [n for n in body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    defs = [n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    tree.body = headers + list(reversed(defs))
    return ast.unparse(tree)


def launder_deadcode(src: str) -> str:
    tree = ast.parse(src)
    extra = ast.parse("def _unused_helper(z):\n    q = z * 3 + 1\n    return q if q > 0 else -q\n").body[0]
    tree.body.append(extra)
    return ast.unparse(tree)


def launder_combo(src: str) -> str:
    return launder_deadcode(launder_comments(launder_reorder(launder_rename(src))))


TRANSFORMS = {
    "identical": lambda s: s,
    "rename_vars": launder_rename,
    "add_comments": launder_comments,
    "reorder_defs": launder_reorder,
    "add_deadcode": launder_deadcode,
    "combo_all": launder_combo,
}


def file_sha(src: str) -> str:
    return hashlib.sha256(src.encode("utf-8")).hexdigest()


def _row(name, out, reg, base_sha):
    m = reg.match(out)
    sim = m["best"]["similarity"] if m["status"] == "MATCH" else m.get("best_similarity", 0.0)
    return {"transform": name, "file_sha_hit": file_sha(out) == base_sha,
            "skeleton_status": m["status"], "skeleton_similarity": sim,
            "skeleton_hit": m["status"] == "MATCH"}


def eval_laundering():
    reg = pv.BuildRegistry(threshold=0.60)
    enrolled = reg.enroll("precision-kernel", SAMPLE)
    base_sha = file_sha(SAMPLE)
    rows = []
    for name, fn in TRANSFORMS.items():
        rows.append(_row(name, fn(SAMPLE), reg, base_sha))
    # 真实抄袭形态：只抠走核心函数并改名（文件级会漏检，函数级应命中）
    tree = ast.parse(SAMPLE)
    fn = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "calibrate"][0]
    stolen = launder_rename(ast.unparse(ast.Module(body=[fn], type_ignores=[])))
    rows.append(_row("steal_single_func", stolen, reg, base_sha))
    # 负样本：无关真实源码不得命中
    other = Path(__file__).with_name("collect.py").read_text(encoding="utf-8")
    neg = reg.match(other)
    return {"registry_root": reg.root_hex, "func_count": enrolled["func_count"],
            "negative_unrelated_status": neg["status"],
            "negative_best_similarity": neg.get("best_similarity", 0.0),
            "rows": rows}


def eval_runtime():
    secret = b"demo-secret-only-not-for-production"
    reg = pv.BuildRegistry()
    reg.enroll("precision-kernel", SAMPLE)
    lic = pv.LicenseVerifier(secret, authorized_tokens=["LIC-DEMO-2026"])
    probe = pv.Probe(secret, reg.root_hex, "calibrate:core", lic=lic)

    # 授权环境：静默
    ok = probe.attest({"stage": "calibrate", "input_len": 8}, license_token="LIC-DEMO-2026")
    # 未授权环境：产出凭证
    bad1 = probe.attest({"stage": "calibrate", "input_len": 8}, license_token=None)
    bad2 = probe.attest({"stage": "stabilize", "input_len": 3}, license_token="WRONG")

    tampered = dict(bad1)
    tampered["ts"] = "1999-01-01T00:00:00Z"  # 改时间戳

    ledger = pv.RuntimeLedger(secret)
    a1 = ledger.add(ok)
    a2 = ledger.add(bad1)
    a3 = ledger.add(bad2)
    a4 = ledger.add(tampered)
    quote = pv.transparent_quote(ledger)
    letter = pv.runtime_letter(quote, claimant="chenhz01-ai", respondent="Example Corp")
    return {
        "authorized_state": ok["auth_state"],
        "unlicensed_state": bad1["auth_state"],
        "verify_good": pv.Probe.verify(bad1, secret)["valid"],
        "verify_tampered": pv.Probe.verify(tampered, secret)["valid"],
        "ledger_accept": [a1["accepted"], a2["accepted"], a3["accepted"], a4["accepted"]],
        "stats": ledger.stats(), "quote": quote,
        "letter_head": letter.splitlines()[:5],
    }


def main():
    out = {"protocol": pv.PROTOCOL, "laundering": eval_laundering(), "runtime": eval_runtime()}
    dest = Path(__file__).with_name("provenance_demo_result.json")
    dest.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2)[:3200])
    print("saved:", dest)


if __name__ == "__main__":
    main()
