"""provenance/1 — 给精密/重要程序加「抗洗白骨架痕迹 + 运行期主动回执」。

升维逻辑（相对文本 canary）：
  文本是被「读」的 → 痕迹靠对方复述暗号，证据弱（可辩解成 RAG/粘贴）。
  程序是被「跑」的 → 痕迹长在 AST 结构骨架里（抗改名/洗白），并在执行到
  关键探针时主动产出带时间戳的 HMAC 回执，证据从「它说过」升到「它跑过」。

三层能力：
  1) 构建期：structural_signature() 抽 AST 结构 5-gram 的 MinHash 签名，
     抗变量名/注释/格式/函数重排洗白；BuildRegistry 用 MMR 承诺全部函数骨架。
  2) 运行期：Probe.attest() 在关键路径执行时生成 HMAC 回执；授权环境静默，
     未授权环境产出可离线验证的 RuntimeReceipt（不采集 PII、不隐蔽外联）。
  3) 主张期：RuntimeLedger 聚合已验证回执 → transparent_quote() 透明报价 →
     runtime_letter() 协商函，复用 collect/1 的护栏（未验证不出单、不威胁曝光）。

诚实边界（不可夸大）：
  - 这是「诚实方之间可离线验证的凭证 + 抬高抵赖成本」，不是防篡改的绝对证明：
    完全控制运行环境且读全源码的一方，理论可伪造 receipt。
  - 回执证明「这段代码被真实执行过」，不等于证明「权重训练用了全文」。
  - 全程无 socket / 无 subprocess / 无文件写入 / 无 PII 采集；只产出字典，
    是否使用、如何主张由调用方决定，且正式主张前须执业律师复核。
  - 零外部依赖，纯 Python 标准库。
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import sysconfig
import time
from collections import Counter

PROTOCOL = "RCPT-PROV/1.1"
_SHINGLE_N = 5
_MINHASH_K = 64
MIN_SHINGLES = 40  # 信息量门槛：结构 shingle 不足的函数不作身份判定（宁可拒判，不猜）
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_THREAT_WORDS = ("不给钱就曝光", "不给钱就公开", "否则公开", "起诉你", "律师函警告")


# ---------------------------------------------------------------- 通用小工具
def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hex(data: bytes) -> str:
    return data.hex()


def _utcnow() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _assert_no_threat(text: str):
    low = text.lower()
    for w in _THREAT_WORDS:
        if w in low:
            raise ValueError(f"护栏拒绝：文案含威胁性表述（{w}）；请走协商与法律程序")


# ---------------------------------------------------------------- 1. 构建期：AST 结构骨架
class _SkeletonCollector(ast.NodeVisitor):
    """把源码压成「结构 token 流」：只保留语法骨架、算子、核心常量，丢弃标识符名。"""

    def __init__(self):
        self.tokens: list[str] = []

    def visit(self, node):
        self.tokens.append(type(node).__name__)
        # 保留算子/比较符等「算法指纹」，它们是精密逻辑最难改的部分
        if isinstance(node, (ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.AugAssign, ast.Compare)):
            for field in ("op", "ops"):
                op = getattr(node, field, None)
                if op is not None:
                    ops = op if isinstance(op, list) else [op]
                    for o in ops:
                        self.tokens.append("OP:" + type(o).__name__)
        # 保留数值与短字符串常量（魔法数/协议常量），跳过 docstring
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, bool):
                self.tokens.append("C:bool:" + str(v))
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                self.tokens.append("C:num:" + repr(v))
            elif isinstance(v, str) and 0 < len(v) <= 24 and not _WORD_RE.fullmatch(v):
                self.tokens.append("C:str:" + v)
        self.generic_visit(node)


def _tokens_of_nodes(nodes) -> list[str]:
    toks = []
    for node in nodes:
        c = _SkeletonCollector()
        c.visit(node)
        toks.extend(c.tokens)
    return toks


def _shingles_from_tokens(toks: list[str], n: int) -> set[str]:
    if len(toks) < n:
        return {"|".join(toks) or "EMPTY"}
    return {"|".join(toks[i:i + n]) for i in range(len(toks) - n + 1)}


def structural_shingles(source: str, n: int = _SHINGLE_N) -> set[str]:
    """返回 AST 结构 token 的 n-gram 集合；对改名、注释、空行、格式不敏感。"""
    return _shingles_from_tokens(_tokens_of_nodes(ast.parse(source).body), n)


def top_defs(source: str) -> list[tuple[str, str]]:
    """拆出每个顶层函数/类的 (名字, 规范化源码)，实现函数级粒度登记。"""
    tree = ast.parse(source)
    out = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.append((node.name, ast.unparse(node)))
    return out


def skeleton_signature(source: str, k: int = _MINHASH_K) -> list[int]:
    """结构化 MinHash 签名：k 个独立 blake2b 置换下每个 shingle 的最小哈希。"""
    shingles = structural_shingles(source)
    sig = []
    for seed in range(k):
        best = (1 << 64) - 1
        for s in sorted(shingles):  # sorted 保证确定性
            h = int.from_bytes(hashlib.blake2b(s.encode("utf-8"), digest_size=8,
                                               person=b"PROV1" + seed.to_bytes(2, "big")).digest(),
                               "big")
            if h < best:
                best = h
        sig.append(best)
    return sig


def _hamming(a: list[int], b: list[int]) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def signature_jaccard(a: list[int], b: list[int]) -> float:
    """MinHash 无偏估计结构 Jaccard 相似度（1.0=骨架一致，0.0=无关）。"""
    return sum(1 for x, y in zip(a, b) if x == y) / max(len(a), 1)


def exact_jaccard(a: set[str], b: set[str]) -> float:
    """精确结构 shingle Jaccard；函数级集合仅几十~几百，无需 MinHash 近似。"""
    return len(a & b) / len(a | b) if (a or b) else 0.0


def skeleton_match(source: str, enrolled_sig: list[int], threshold: float = 0.60) -> dict:
    """兼容旧接口：MinHash 估计（仅作快速召回；正式判决见 BuildRegistry.match）。"""
    sig = skeleton_signature(source, k=len(enrolled_sig))
    sim = signature_jaccard(sig, enrolled_sig)
    return {"similarity": round(sim, 4), "hit": sim >= threshold, "threshold": threshold}


class BuildRegistry:
    """构建期承诺：按「函数级」把每个顶层定义的完整结构 shingle 集合写入 MMR。

    两次较真迭代：
      1) 文件级 → 函数级：抠走单个核心函数并改名时，文件级 0.4844 < 0.60 漏检。
      2) MinHash 估计 → 精确 Jaccard + 最小信息量门槛：极简骨架（只差一个 >/< 算子）
         在 MinHash 下误报 0.6094，精确 Jaccard 降到 0.5676；且 shingle < MIN_SHINGLES
         的函数信息量不足，登记即拒、判定即拒判（TOO_SHORT），不靠近似赌运气。
    MMR 承诺的是完整 shingle 集合，第三方可精确复算 Jaccard，无估计方差。
    """

    def __init__(self, threshold: float = 0.60, min_shingles: int = MIN_SHINGLES):
        from mmr import MMR
        self.mmr = MMR()
        self.threshold = threshold
        self.min_shingles = min_shingles
        self.entries: list[dict] = []

    def enroll(self, name: str, source: str) -> dict:
        defs = top_defs(source)
        if not defs:
            raise ValueError("源码中未找到顶层函数/类，无法建立函数级骨架")
        leaves = []
        for qualname, seg in defs:
            shingles = sorted(structural_shingles(seg))
            if len(shingles) < self.min_shingles:
                raise ValueError(
                    f"函数 {qualname} 结构 shingle 仅 {len(shingles)} < {self.min_shingles}，"
                    "信息量不足，拒绝登记为身份凭证（宁可拒判，不猜）")
            leaf = {
                "protocol": PROTOCOL, "kind": "func-skeleton", "name": name,
                "qualname": qualname, "shingles": shingles,
                "shingle_count": len(shingles),
            }
            idx = self.mmr.append(_canon(leaf))
            self.entries.append({"idx": idx, "name": name, "qualname": qualname,
                                 "shingles": set(shingles), "leaf": leaf})
            leaves.append({"idx": idx, "qualname": qualname})
        return {"name": name, "root": self.mmr.root_hex(),
                "func_count": len(defs), "leaves": leaves}

    @property
    def root_hex(self) -> str:
        return self.mmr.root_hex()

    def match(self, source: str) -> dict:
        """对待检源码的每个顶层函数，在全部已登记骨架集合中精确判重。

        信息量不足（shingle < min_shingles）的函数判 TOO_SHORT，不计命中也不计误报；
        任一核心函数过阈值即 MATCH；同一待检函数对多个登记叶过近时判 AMBIGUOUS。
        """
        qdefs = top_defs(source)
        if not qdefs:
            return {"status": "NO_MATCH", "best_similarity": 0.0, "reason": "no_top_level_def"}
        best = (0.0, None)
        hits = []
        too_short = []
        for qname, seg in qdefs:
            qs = structural_shingles(seg)
            if len(qs) < self.min_shingles:
                too_short.append({"query_func": qname, "shingle_count": len(qs)})
                continue
            for e in self.entries:
                sim = exact_jaccard(qs, e["shingles"])
                if sim > best[0]:
                    best = (sim, f"{e['name']}.{e['qualname']}")
                if sim >= self.threshold:
                    hits.append({"owner": e["name"], "qualname": e["qualname"],
                                 "query_func": qname, "similarity": round(sim, 4),
                                 "idx": e["idx"]})
        if not hits:
            return {"status": "NO_MATCH", "best_similarity": round(best[0], 4),
                    "too_short": too_short}
        by_q: dict[str, list[dict]] = {}
        for h in hits:
            by_q.setdefault(h["query_func"], []).append(h)
        for hs in by_q.values():
            if len(hs) > 1:
                hs.sort(key=lambda h: -h["similarity"])
                if hs[0]["similarity"] - hs[1]["similarity"] < 0.05:
                    return {"status": "AMBIGUOUS", "candidates": hs[:5]}
        hits.sort(key=lambda h: -h["similarity"])
        return {"status": "MATCH", "best": hits[0], "candidates": hits[:5],
                "too_short": too_short}

    def prove(self, idx: int) -> dict:
        return self.mmr.proof(idx)

    @staticmethod
    def verify_proof(data_leaf: dict, proof: dict) -> bool:
        from mmr import MMR
        return MMR.verify(_canon(data_leaf), proof)


# ---------------------------------------------------------------- 2. 运行期：主动回执
def _env_fingerprint() -> dict:
    """只取非隐私的运行时环境白名单；绝不采集路径/用户名/主机名/命令行/PID。"""
    # 用 sysconfig.get_platform() 而非 platform.machine()：后者在 Windows 会触发
    # socket.gethostname 与 _wmi.exec_query 只读查询；前者是纯字符串计算，动态审计 0 事件。
    return {
        "os": os.name,
        "machine": sysconfig.get_platform(),
        "py": f"{sys.version_info.major}.{sys.version_info.minor}",
    }


class LicenseVerifier:
    """授权核验：以 HMAC 预置授权码判定当前环境是否合法，合法则静默。"""

    def __init__(self, secret: bytes, authorized_tokens: list[str] | None = None):
        self.secret = secret
        self.authorized = set(authorized_tokens or [])

    def tag(self, token: str) -> str:
        return _hex(hmac.new(self.secret, b"LIC\0" + token.encode(), hashlib.sha256).digest())

    def is_authorized(self, token: str | None) -> bool:
        return bool(token) and (token in self.authorized or
                                any(hmac.compare_digest(self.tag(token), self.tag(t))
                                    for t in self.authorized))


class Probe:
    """嵌入程序关键路径的探针：执行到即产出可离线验证的 HMAC 运行回执。

    用法（在精密函数的关键分支里）：
        probe.attest({"stage": "core-step"}, license_token=os.environ.get("LIC"))
    授权环境返回 auth_state="AUTHORIZED" 且不落凭证；
    未授权环境返回 auth_state="UNLICENSED_RUN" + 完整 RuntimeReceipt。
    """

    def __init__(self, secret: bytes, program_root: str, probe_id: str,
                 lic: LicenseVerifier | None = None):
        self.secret = secret
        self.program_root = program_root
        self.probe_id = probe_id
        self.lic = lic or LicenseVerifier(secret)

    def attest(self, context: dict, *, license_token: str | None = None,
               now: str | None = None) -> dict:
        ts = now or _utcnow()
        nonce = secrets.token_hex(8)
        ctx_digest = _hex(_sha256(_canon(context)))
        auth = self.lic.is_authorized(license_token)
        # HMAC 绑定：程序根 + 探针 id + 上下文 + 时间 + nonce，缺一不可伪造
        msg = _canon({"program_root": self.program_root, "probe_id": self.probe_id,
                      "ctx_digest": ctx_digest, "ts": ts, "nonce": nonce,
                      "authorized": auth})
        tag = _hex(hmac.new(self.secret, b"RUN\0" + msg, hashlib.sha256).digest())
        receipt = {
            "protocol": PROTOCOL, "kind": "runtime-receipt",
            "program_root": self.program_root, "probe_id": self.probe_id,
            "context": context, "ctx_digest": ctx_digest,
            "env": _env_fingerprint(), "ts": ts, "nonce": nonce,
            "auth_state": "AUTHORIZED" if auth else "UNLICENSED_RUN",
            "probe_tag": tag,
        }
        return receipt

    @staticmethod
    def verify(receipt: dict, secret: bytes, expected_root: str | None = None) -> dict:
        """离线验证：重算 HMAC，核对协议/字段/环境白名单/授权态一致性。

        expected_root 若给定，则凭证必须锚定到该程序骨架根，防止跨程序冒用。
        """
        errs = []
        if receipt.get("protocol") != PROTOCOL or receipt.get("kind") != "runtime-receipt":
            errs.append("协议或类型不匹配")
        for f in ("program_root", "probe_id", "ctx_digest", "ts", "nonce", "probe_tag", "env"):
            if f not in receipt:
                errs.append(f"缺字段 {f}")
        if errs:
            return {"valid": False, "reasons": errs}
        if expected_root is not None and not hmac.compare_digest(
                str(receipt.get("program_root")), str(expected_root)):
            errs.append("program_root 与期望程序不一致（跨程序冒用）")
        allowed_env = {"os", "machine", "py"}
        if set(receipt["env"]) - allowed_env:
            errs.append("环境字段越界（疑似采集 PII）")
        if _hex(_sha256(_canon(receipt["context"]))) != receipt["ctx_digest"]:
            errs.append("上下文摘要不匹配")
        auth = receipt.get("auth_state") == "AUTHORIZED"
        msg = _canon({"program_root": receipt["program_root"], "probe_id": receipt["probe_id"],
                      "ctx_digest": receipt["ctx_digest"], "ts": receipt["ts"],
                      "nonce": receipt["nonce"], "authorized": auth})
        expect = _hex(hmac.new(secret, b"RUN\0" + msg, hashlib.sha256).digest())
        if not hmac.compare_digest(expect, receipt["probe_tag"]):
            errs.append("probe_tag 校验失败（篡改或密钥不符）")
        return {"valid": not errs, "reasons": errs}


# ---------------------------------------------------------------- 3. 主张期：聚合 + 报价 + 协商函
class RuntimeLedger:
    """只收纳通过 verify 的 UNLICENSED_RUN 凭证，按 nonce 去重。"""

    def __init__(self, secret: bytes, expected_root: str | None = None):
        self.secret = secret
        self.expected_root = expected_root
        self.receipts: list[dict] = []
        self._seen: set[str] = set()

    def add(self, receipt: dict) -> dict:
        v = Probe.verify(receipt, self.secret, expected_root=self.expected_root)
        if not v["valid"] or receipt.get("auth_state") != "UNLICENSED_RUN":
            return {"accepted": False, "reasons": v["reasons"] or ["非未授权运行凭证"]}
        if receipt["nonce"] in self._seen:
            return {"accepted": False, "reasons": ["重复凭证"]}
        self._seen.add(receipt["nonce"])
        self.receipts.append(receipt)
        return {"accepted": True}

    def stats(self) -> dict:
        programs = {r["program_root"] for r in self.receipts}
        hosts = {tuple(sorted(r["env"].items())) for r in self.receipts}
        return {"H_confirmed_runs": len(self.receipts), "D_unique_programs": len(programs),
                "D_unique_env": len(hosts)}


def transparent_quote(ledger: dict, *, base_fee: float = 50.0,
                      per_run: float = 2.0, per_env: float = 25.0,
                      cap_usd: float = 5000.0) -> dict:
    """透明可复算报价：与 collect/1 同一思路，金额只由已验证计数与公开公式决定。"""
    s = ledger.stats() if isinstance(ledger, RuntimeLedger) else ledger
    raw = base_fee + per_run * s["H_confirmed_runs"] + per_env * (s["D_unique_env"] - 1)
    amount = round(min(max(raw, 0.0), cap_usd), 2)
    return {
        "protocol": PROTOCOL, "formula": "base + per_run*H + per_env*(D_env-1), capped",
        "params": {"base_fee": base_fee, "per_run": per_run,
                   "per_env": per_env, "cap_usd": cap_usd},
        "counts": s, "raw_usd": round(raw, 2), "amount_usd": amount,
        "anchored_root": (ledger.receipts[0]["program_root"]
                          if isinstance(ledger, RuntimeLedger) and ledger.receipts else None),
    }


def runtime_letter(quote: dict, *, claimant: str, respondent: str,
                   respond_days: int = 30) -> str:
    """许可协商函：先验报价、再出函；只谈授权与分成，不写威胁性表述。"""
    if quote.get("protocol") != PROTOCOL or not quote.get("anchored_root"):
        raise ValueError("未通过验证的报价不出函")
    c = quote["counts"]
    body = (
        f"致：{respondent}\n"
        f"发函方：{claimant}（程序权利人或授权代理）\n"
        f"主题：程序骨架与运行回执的许可协商（{PROTOCOL}）\n\n"
        f"我们登记了程序结构承诺根 {quote['anchored_root'][:16]}…，"
        f"并留存 {c['H_confirmed_runs']} 条可离线复算的运行回执"
        f"（涉及 {c['D_unique_env']} 类运行环境）。\n"
        f"按公开公式测算的授权参考费用为 {quote['amount_usd']} USD"
        f"（base + per_run*H + per_env*(D_env-1)，上限 {quote['params']['cap_usd']}）。\n\n"
        f"我们无意公开指认，先私下函询并给予 {respond_days} 天核对与说明来源的窗口："
        f"若这些执行来自合法授权、已获第三方许可或独立实现，请提供可验证说明，我们即刻撤回；"
        f"若属未授权集成，欢迎协商一次性许可或持续分成，并签署不披露条款。\n"
        f"所有回执均可用登记密钥离线复算，不含任何个人隐私字段。\n"
        f"正式主张前请由双方执业律师复核；不同法域规则不同。\n"
    )
    _assert_no_threat(body)
    return body
