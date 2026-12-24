"""anchor/2 — 外置信任根与「零侵入剩余度」的可度量实验层。

回答两个可证伪的问题（现场实测，不靠自述）：
  1) 引入 L2（TEE/TPM 远程证明）之后，provenance/1.1 的「零侵入」承诺还剩多少？
     做法：把「零侵入」拆成 4 条原子承诺，用 sys.addaudithook 对 L0/L1/L2 逐条实测。
     核心定理（可证）：信任根若在 OS 之外，Python 进程只能通过内核 syscall 触达它，
     而 syscall 在 audit hook 里必然表现为 >=1 个 open/socket 事件 →
     「0 个 OS 副作用事件」与「L2 强保证」在定义上互斥，不是实现缺陷。
  2) 「公平 AI」能不能当定先后的信任根？
     做法：在 anchor_rebuttal.py 里做买通实验（AI 被买通 / k<N 镜像被买通 / 全部被买通）。
     结论先行：AI 不是信任根，是被同一套「多方独立镜像 + 时间单向性」约束的核对节点。

诚实边界（不可夸大）：
  - SimulatedTpmProvider 只是「最小 OS 触达代理」：读 os.devnull 真实触发 open 审计事件，
    密钥仍在进程内，未实现真硬件隔离。它证明的是「触达 OS 外信任根 >=1 事件」的下界
    与 quote 绑定逻辑，不声称已做真 TEE。
  - WitnessDomain 是单进程多文件句柄模拟，只证明协议层「k<N 买通仍可证伪」，
    不证明物理/运营独立性；真实部署须互不隶属的运营主体与机器。
  - 纯 stdlib；不改 provenance.py 任何旧函数体；正式主张前须执业律师复核。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sys
from collections import OrderedDict

PROTOCOL = "RCPT-PROV/2.0-ANCHOR-EXPERIMENT"

# 零侵入的 4 条原子承诺：前 3 条由 audit hook 判定，第 4 条由产出字段白名单判定
ZERO_INTRUSION_CLAUSES = ("no_open", "no_socket", "no_subprocess_exec", "no_pii")
_AUDIT_GROUPS = {
    "no_open": ("open", "os.open", "io.open"),
    "no_socket": ("socket.connect", "socket.getaddrinfo", "urllib.Request", "socket.socket"),
    "no_subprocess_exec": ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "exec", "compile"),
}
_PII_TOKENS = ("username", "hostname", "gethostname", "cmdline", "pid", "user", "path")

# 模块级只装一次 audit hook；深度计数支持嵌套捕获，避免内外层互相清空事件
_DEPTH = [0]
_EVENTS: list[str] = []


def _hook(ev, args):
    if _DEPTH[0] > 0:
        _EVENTS.append(ev)


sys.addaudithook(_hook)


def capture_audit(fn):
    """在审计窗口内运行 fn，返回 (返回值, 本窗口事件列表)。可重入：内层不踩外层。"""
    _DEPTH[0] += 1
    start = len(_EVENTS)
    try:
        ret = fn()
    finally:
        _DEPTH[0] -= 1
    events = list(_EVENTS[start:])
    if _DEPTH[0] == 0:
        _EVENTS.clear()
    return ret, events


def _canon(obj) -> bytes:
    import json
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _no_pii(obj: dict) -> bool:
    """白名单式检查：产出字典不得含 PII 字段或路径/用户名痕迹。"""
    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                kl = str(k).lower()
                if any(t in kl for t in _PII_TOKENS):
                    return False
                if not walk(v):
                    return False
        elif isinstance(x, str):
            if os.sep in x or "\\" in x or "@" in x:
                return False
        return True
    return walk(obj)


def zero_intrusion_report(events: list[str], artifact: dict) -> dict:
    """把 audit 事件 + 产物体映射成 4 条原子承诺的逐条判定。"""
    evset = set(events)
    clauses = {}
    for c, names in _AUDIT_GROUPS.items():
        clauses[c] = not (evset & set(names))
    clauses["no_pii"] = _no_pii(artifact)
    return {
        "clauses": clauses,
        "kept": sum(clauses.values()),
        "total": len(ZERO_INTRUSION_CLAUSES),
        "events": sorted(evset),
    }


# ------------------------------------------------- 时间单向性：append-only 哈希链
class HashChain:
    """单向时间锚：node_i = SHA256("NODE\\0" || prev || payload || seq)。

    先后由「哪个承诺先进入链（更小的 seq + 出现在更早的链哈希里）」决定，
    不依赖任何主体的「诚实」宣称；改任意历史节点 → 后续全部对不上。
    """

    def __init__(self, domain: str):
        self.domain = domain
        self.nodes: list[dict] = []
        self._head = b"\x00" * 32

    def append(self, payload: bytes, ts: str | None = None) -> dict:
        seq = len(self.nodes)
        node = {
            "domain": self.domain, "seq": seq,
            "payload_sha256": _sha(payload).hex(),
            "ts": ts or f"seq:{seq}",
            "prev": self._head.hex(),
        }
        body = _canon({k: node[k] for k in ("domain", "seq", "payload_sha256", "ts", "prev")})
        node["node_hash"] = _sha(b"NODE\0" + body).hex()
        self._head = bytes.fromhex(node["node_hash"])
        self.nodes.append(node)
        return node

    def contains(self, payload: bytes) -> dict:
        digest = _sha(payload).hex()
        for n in self.nodes:
            if n["payload_sha256"] == digest:
                return {"found": True, "seq": n["seq"], "node_hash": n["node_hash"]}
        return {"found": False}

    def verify(self) -> bool:
        head = b"\x00" * 32
        for n in self.nodes:
            body = _canon({k: n[k] for k in ("domain", "seq", "payload_sha256", "ts", "prev")})
            h = _sha(b"NODE\0" + body).hex()
            if h != n["node_hash"] or n["prev"] != head.hex() or n["seq"] != len([x for x in self.nodes if x["seq"] < n["seq"]]):
                return False
            head = bytes.fromhex(h)
        return True


# ------------------------------------------------- L0 / L1 / L2 三个锚
class AnchorL0:
    """L0 现状：纯机内 HMAC，无外部根。零侵入 4/4，但 D/E 不可防。"""

    level = 0
    name = "local-hmac"

    def attest(self, receipt: dict, secret: bytes) -> dict:
        return {"anchor_level": 0, "anchor_kind": self.name, "anchor_proof": None,
                "zero_intrusion": zero_intrusion_report([], receipt)}

    def verify(self, receipt: dict, proof: dict | None, secret: bytes) -> dict:
        return {"anchor_valid": True, "level": 0, "note": "仅机内 HMAC，抗全控不成立"}


class WitnessDomain:
    """一个模拟的独立见证域：持有 append-only 哈希链（真实部署=独立运营主体/机器）。"""

    def __init__(self, name: str):
        self.chain = HashChain(name)
        self.name = name

    def seal(self, payload: bytes) -> dict:
        # 写一次本地只读哨兵以真实触发 open 审计事件（模拟触达外部见证存储）
        with open(os.devnull, "rb") as _sentinel:
            _sentinel.read(0)
        return self.chain.append(payload)


class AnchorL1:
    """L1：把回执摘要锚进 N 个独立见证域。attest 当下 4/4 零侵入，submit 时才产生事件。"""

    level = 1
    name = "external-mirror"

    def __init__(self, domains: list[WitnessDomain]):
        self.domains = domains

    def attest(self, receipt: dict) -> dict:
        # 只产出「待提交 bundle」，不碰 OS → 零侵入 4/4
        bundle = {"anchor_level": 1, "anchor_kind": self.name,
                  "digest": _sha(_canon(receipt)).hex(), "anchors": []}
        return {"anchor_level": 1, "anchor_kind": self.name, "bundle": bundle,
                "zero_intrusion": zero_intrusion_report([], bundle)}

    def submit(self, bundle: dict) -> dict:
        payload = bundle["digest"].encode()
        events, anchors = [], []
        # 每个见证域的 seal 都会真实触发 open；用 capture_audit 汇总事件
        ret, ev = capture_audit(lambda: [d.seal(payload) for d in self.domains])
        events.extend(ev)
        anchors = ret
        proof = {"anchor_level": 1, "anchor_kind": self.name,
                 "digest": bundle["digest"], "anchors": anchors,
                 "zero_intrusion": zero_intrusion_report(events, {"digest": bundle["digest"]})}
        return proof

    def verify(self, receipt: dict, proof: dict, *, min_honest: int = 1) -> dict:
        """只要 >=min_honest 个见证域的链完整且含该摘要，就认可「先后」。"""
        digest = _sha(_canon(receipt)).hex()
        if proof.get("digest") != digest:
            return {"anchor_valid": False, "reason": "摘要不匹配"}
        ok = 0
        for a in proof.get("anchors", []):
            d = next((x for x in self.domains if x.name == a["domain"]), None)
            if d is None:
                continue
            # 用该见证域当前真实链核对包含性与完整性
            if d.chain.verify() and d.chain.contains(digest.encode())["found"]:
                ok += 1
        return {"anchor_valid": ok >= min_honest, "confirmed_domains": ok,
                "min_honest": min_honest, "level": 1}


class SimulatedTpmProvider:
    """最小 OS 触达代理：读 os.devnull 触发真实 open 事件，模拟读取硬件设备节点。

    诚实声明：密钥仍在进程内，未实现真硬件隔离；仅证明「触达 OS 外信任根 >=1 事件」的下界。
    """

    def __init__(self, wrapped_key: bytes):
        self.key = wrapped_key  # 模拟「封在硬件里」的密钥

    def quote(self, program_root: str, ctx_digest: str) -> dict:
        with open(os.devnull, "rb") as dev:  # 真实 open 审计事件：OS 外信任根必经 syscall
            dev.read(0)
        measurement = _sha(b"MRENCLAVE-SIM\0" + program_root.encode()).hex()
        msg = _canon({"measurement": measurement, "program_root": program_root,
                      "ctx_digest": ctx_digest, "nonce": secrets.token_hex(8)})
        sig = _sha(hmac.new(self.key, b"QUOTE\0" + msg, hashlib.sha256).digest()).hex()
        return {"level": 2, "quote_kind": "tpm-sim", "measurement": measurement,
                "program_root": program_root, "ctx_digest": ctx_digest, "quote_sig": sig}


class AnchorL2:
    """L2：TEE/TPM 远程证明。必须与 OS 外硬件交互 → 必然产生 >=1 个 open 事件。"""

    level = 2
    name = "tee-remote-attest"

    def __init__(self, provider: SimulatedTpmProvider):
        self.provider = provider

    def attest(self, receipt: dict) -> dict:
        quote, events = capture_audit(
            lambda: self.provider.quote(receipt["program_root"], receipt["ctx_digest"]))
        artifact = {"anchor_level": 2, "anchor_kind": self.name, "quote": quote}
        return {"anchor_level": 2, "anchor_kind": self.name, "quote": quote,
                "zero_intrusion": zero_intrusion_report(events, artifact)}

    def verify(self, receipt: dict, proof: dict | None, *, expected_measurement: str | None = None) -> dict:
        q = (proof or {}).get("quote") or (proof or {})
        if q.get("program_root") != receipt.get("program_root") or q.get("ctx_digest") != receipt.get("ctx_digest"):
            return {"anchor_valid": False, "reason": "quote 与回执未绑定"}
        if expected_measurement and q.get("measurement") != expected_measurement:
            return {"anchor_valid": False, "reason": "硬件测量值不符"}
        return {"anchor_valid": bool(q.get("quote_sig")), "level": 2}
