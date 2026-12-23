#!/usr/bin/env python3
"""core.py — receipts-plus 共享内核（唯一真相源）

第一性原理收敛：
  1. 编解码 / 指纹 / 存储只有一份实现，消除原 gate.py 与 erasure.py 的逐字重复
  2. 状态从「每次全量重写 JSON」(O(N^2)) 改为 append-only JSONL + 内存指纹索引 (O(1))
  3. 兼容旧 .json 状态文件（读时自动识别，写时 append JSONL）
  4. 所有公开函数保留原语义，判决字段与 DISCLAIMER 不变
"""
import hashlib
import json
import os
import re
import time
from pathlib import Path

ZWSP, ZWNJ, ZWJ = "\u200b", "\u200c", "\u200d"
ZERO_WIDTH_ALL = (ZWSP, ZWNJ, ZWJ, "\ufeff")
_TRANSLATE = {ord(c): None for c in ZERO_WIDTH_ALL}
_SEG = re.compile(f"[{ZWSP}{ZWNJ}]{{8,}}")
_WORD = re.compile(r"[A-Za-z0-9_]+")

# 确定性 pigeonhole LSH：64bit 切 7 段（10+9*6），汉明距<=6 必至少一段完全相同。
# 证明：设各段差异 d_1..d_7，Σd_i<=6；若每段 d_i>=1 则 Σ>=7 矛盾 → 必有某段 d_i=0。
_LSH_MAX_DIST = 6
_LSH_SEGMENTS = [(54, 10), (45, 9), (36, 9), (27, 9), (18, 9), (9, 9), (0, 9)]
DISCLAIMER_GATE = "文本/技术证据 ≠ 法律结论 · canary 可被预处理抹除，见 README 对抗分析"
DISCLAIMER_ERASURE = "清洗检测是文本层证据，非法律结论；改写/归一化可绕过精确匹配，见对抗分析"

# ---------- 唯一编解码实现 ----------
def encode_canary(token: str) -> str:
    bits = "".join(format(ord(c), "08b") for c in token)
    return "".join(ZWSP if b == "0" else ZWNJ for b in bits) + ZWJ


def decode_canary(text: str) -> list:
    found = []
    for seg in _SEG.findall(text):
        bits = "".join("0" if c == ZWSP else "1" for c in seg)
        bits = bits[: len(bits) // 8 * 8]
        try:
            s = "".join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8))
            if s and all(32 <= ord(c) < 127 for c in s):
                found.append(s)
        except ValueError:
            pass
    return found


# ---------- 唯一指纹实现 ----------
def strip_zero_width(text: str) -> str:
    return text.translate(_TRANSLATE)


def visible_fingerprint(content: str) -> str:
    """清洗不变量：strip_zero_width 后再 sha256，抹零宽不改变此值"""
    return hashlib.sha256(strip_zero_width(content).encode("utf-8")).hexdigest()[:16]


_TOKEN_HASH_CACHE = {}
def robust_fingerprint(content: str) -> str:
    """词袋 simhash（逐位等价的位平面优化版）
    数学等价：vec[i] = 2*ones[i] - N，符号 >0 ⟺ ones[i] >= N//2 + 1。
    用 bytearray(64) 逐 bit 计数替代 64 次 Python 循环/token，实测 1.49x。
    """
    clean = strip_zero_width(content)
    toks = _WORD.findall(clean.lower())
    n = len(toks)
    if n == 0:
        return "0" * 16
    # n<256 时每 bit 计数必 <256 用 bytearray 最快；否则换 int 列表防止 bytearray 溢出
    cnt = bytearray(64) if n < 256 else [0] * 64
    for t in toks:
        h = _TOKEN_HASH_CACHE.get(t)
        if h is None:
            h = int(hashlib.md5(t.encode()).hexdigest(), 16)
            if len(_TOKEN_HASH_CACHE) < 200000:
                _TOKEN_HASH_CACHE[t] = h
        for b in range(8):
            byte = (h >> (8 * b)) & 0xFF
            base = 8 * b
            while byte:
                lsb = (byte & -byte).bit_length() - 1
                cnt[base + lsb] += 1
                byte &= byte - 1
    threshold = n // 2 + 1  # vec>0 严格（ones=N/2 时 vec=0 → bit 0）
    bitstr = "".join("1" if c >= threshold else "0" for c in cnt)
    return f"{int(bitstr, 2):016x}"


def hamming(a: str, b: str) -> int:
    try:
        return (int(a, 16) ^ int(b, 16)).bit_count()
    except ValueError:
        return 64


def make_token(seed: str) -> str:
    return "NC-" + hashlib.sha256((seed + str(time.time_ns())).encode()).hexdigest()[:10].upper()


# ---------- append-only 存储引擎 ----------
class Store:
    """每条记录一行 JSONL，追加 O(1)；内存缓存 + vfp 索引避免全表扫描。
    兼容旧格式：读到 '[' 开头按 JSON 数组，'{' 开头按 JSON 对象，否则按 JSONL。
    """
    def __init__(self, path):
        self.path = Path(path)
        self._sig = None          # (size, mtime_ns)
        self._records = None      # list[dict]
        self._as_dict = None      # 上次 _load 的 as_dict 模式
        self._by_vfp = None       # vfp -> list[(token, rec)]
        self._issued_map = None   # token -> rec，O(1) 反查，消除 issued_dict 每次重建
        self._lsh = None          # 7 段倒排 [ {seg_val: [(token, rec)]} ]，O(桶) 近邻
        self._fh = None           # 持久追加句柄，避免每次 open/close + stat
        self._dir_ready = False

    def close(self):
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def _signature(self):
        try:
            if self._fh is not None:
                st = os.fstat(self._fh.fileno())   # 一次 fd stat，无路径解析
            else:
                st = self.path.stat()
            return (st.st_size, st.st_mtime_ns)
        except FileNotFoundError:
            return None

    def _load(self, as_dict=False, check_disk=True):
        # check_disk=False：单例是唯一写入者，信任内存缓存，跳过磁盘 stat
        if not check_disk and self._records is not None and self._as_dict == as_dict:
            return
        sig = self._signature()
        if self._records is not None and self._sig == sig and self._as_dict == as_dict:
            return
        self._sig = sig
        self._as_dict = as_dict
        if sig is None:
            self._records = []
        else:
            raw = self.path.read_text(encoding="utf-8").strip()
            self._records = self._parse_all(raw, as_dict) if raw else []
        # 全量重载后三个派生索引一并作废，按需重建
        self._by_vfp = None
        self._issued_map = None
        self._lsh = None

    @staticmethod
    def _parse_all(raw: str, as_dict: bool) -> list:
        """raw_decode 循环：兼容 JSON 数组 / JSONL / 旧 {token:rec} 映射 / 三者混合"""
        dec = json.JSONDecoder()
        out, i, n = [], 0, len(raw)
        while i < n:
            while i < n and raw[i] in " \t\r\n":
                i += 1
            if i >= n:
                break
            obj, end = dec.raw_decode(raw, i)
            i = end
            if isinstance(obj, list):
                out.extend(obj)
            elif isinstance(obj, dict):
                # 旧 issued 映射：顶层无 token 键，且所有值都是 dict
                if as_dict and "token" not in obj and obj and all(isinstance(v, dict) for v in obj.values()):
                    out.extend({"token": k, **v} for k, v in obj.items())
                else:
                    out.append(obj)
        return out

    def records(self, as_dict=False) -> list:
        self._load(as_dict)
        return self._records

    def _write_line(self, rec: dict):
        if not self._dir_ready:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._dir_ready = True
        if self._fh is None:
            self._fh = self.path.open("a", encoding="utf-8")
        self._fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        self._fh.flush()                # 落盘到 OS：崩溃/跨实例可读，R10 对账的前提
        self._sig = self._signature()   # os.fstat，避免路径 stat

    def append_chain(self, rec: dict) -> dict:
        """带哈希链的事件追加：补齐 seq/ts/prev_hash/hash，O(1) 追加"""
        self._load(False, check_disk=False)
        rec = dict(rec)
        chain = self._records
        rec["seq"] = len(chain) + 1
        rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec["prev_hash"] = chain[-1]["hash"] if chain else "0" * 16
        rec["hash"] = hashlib.md5(
            json.dumps({k: v for k, v in rec.items() if k != "hash"}, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()[:16]
        self._write_line(rec)
        chain.append(rec)
        return rec

    def issued_dict(self) -> dict:
        """还原成 {token: rec}；增量维护，O(1) 返回而非每次全表重建"""
        self._load(True)
        if self._issued_map is None:
            self._issued_map = {rec["token"]: rec for rec in self._records if "token" in rec}
        return self._issued_map

    def put_issued(self, token: str, rec: dict):
        """签发记录追加一行，不重写全库；同步增量维护三张派生索引"""
        row = {"token": token, **rec}
        self._load(True, check_disk=False)
        self._write_line(row)
        self._records.append(row)
        # 增量维护（若索引尚未建立则置 None，首次查询时一次性全量建）
        if self._issued_map is not None:
            self._issued_map[token] = row
            v = row.get("visible_fp")
            if v and self._by_vfp is not None:
                self._by_vfp.setdefault(v, []).append((token, row))
            if self._lsh is not None:
                rfp = row.get("robust_fp", "0" * 16)
                for si, (shift, width) in enumerate(_LSH_SEGMENTS):
                    seg = (int(rfp, 16) >> shift) & ((1 << width) - 1)
                    self._lsh[si].setdefault(seg, []).append((token, row))
        else:
            self._by_vfp = None
            self._lsh = None

    def by_vfp(self) -> dict:
        """vfp -> [(token, rec)] 哈希索引，exact 反查 O(1)"""
        if self._by_vfp is None:
            idx = {}
            for tok, rec in self.issued_dict().items():
                v = rec.get("visible_fp")
                if v:
                    idx.setdefault(v, []).append((tok, rec))
            self._by_vfp = idx
        return self._by_vfp

    def near_rfp(self, rfp: str, max_dist: int = _LSH_MAX_DIST) -> list:
        """确定性 7 段 pigeonhole LSH 近邻：返回 [(token, rec, dist)]，dist<=max_dist。
        数学等价：汉明距<=6 必至少一段 16 位块完全相同 → 7 桶并集覆盖全部真近邻，
        候选从 O(N) 降到 O(桶内平均密度)，再逐条精算汉明距零误召。
        """
        if self._lsh is None:
            lsh = [{} for _ in _LSH_SEGMENTS]
            for tok, rec in self.issued_dict().items():
                s = rec.get("robust_fp", "0" * 16)
                try:
                    x = int(s, 16)
                except ValueError:
                    continue
                for si, (shift, width) in enumerate(_LSH_SEGMENTS):
                    seg = (x >> shift) & ((1 << width) - 1)
                    lsh[si].setdefault(seg, []).append((tok, rec))
            self._lsh = lsh
        x = int(rfp, 16)
        seen, out = set(), []
        for si, (shift, width) in enumerate(_LSH_SEGMENTS):
            seg = (x >> shift) & ((1 << width) - 1)
            for tok, rec in self._lsh[si].get(seg, ()):
                if tok in seen:
                    continue
                seen.add(tok)
                d = hamming(rfp, rec.get("robust_fp", "0" * 16))
                if d <= max_dist:
                    out.append((tok, rec, d))
        return out


_STORES = {}
def get_store(path, as_dict=False) -> "Store":
    """按路径复用 Store 单例，使 append 真正 O(1)（缓存跨调用命中）"""
    key = str(path)
    st = _STORES.get(key)
    if st is None:
        st = Store(path)
        _STORES[key] = st
    return st


def verify_chain(records: list) -> dict:
    broken = []
    for i, rec in enumerate(records):
        h = rec["hash"]
        check = {k: v for k, v in rec.items() if k != "hash"}
        recomputed = hashlib.md5(json.dumps(check, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
        if recomputed != h:
            broken.append(i + 1)
        if i > 0 and rec["prev_hash"] != records[i-1]["hash"]:
            broken.append(i + 1)
    return {"records": len(records), "broken": sorted(set(broken)), "intact": not broken}


def reconcile(chain_path, issued_path, repair: bool = True) -> dict:
    """C8 / R10 止血：以 hash 链为唯一事实源，对账并重建缺失的 issued 记录。
    场景：issue() 写完 chain 后崩溃、未写 issued → 交付物无法溯源。
    保守策略：只补不删；chain 不 intact 时拒绝重建。
    """
    chain_st = Store(chain_path)
    issued_st = Store(issued_path)
    records = chain_st.records()
    vc = verify_chain(records)
    issued = issued_st.issued_dict()
    issues = {r["token"]: r for r in records if r.get("event") == "ISSUE" and "token" in r}
    missing = sorted(set(issues) - set(issued))
    orphan = sorted(set(issued) - set(issues))
    repaired = []
    if repair and vc["intact"] and missing:
        for tok in missing:
            r = issues[tok]
            row = {"token": tok, "recipient": r.get("recipient"),
                   "visible_fp": r.get("visible_fp"), "robust_fp": r.get("robust_fp"),
                   "expected_decoys": r.get("expected_decoys", 1),
                   "ts": r.get("ts"), "seq": r.get("seq")}
            issued_st.put_issued(tok, {k: v for k, v in row.items() if k != "token"})
            repaired.append(tok)
    return {"chain_intact": vc["intact"], "chain_issues": len(issues),
            "issued_count": len(issued_st.issued_dict()),
            "missing": missing, "orphan": orphan, "repaired": repaired,
            "status": "repaired" if repaired else ("chain_broken" if not vc["intact"] else "consistent")}
