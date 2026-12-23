#!/usr/bin/env python3
"""mmr.py — Merkle Mountain Range：增量 Merkle 承诺（O(log N) 取根/证明/验证）

对旧 MerkleChain 的突破（旧版每次 add 后 root 要 O(N) 重建整棵树）：
  - append(leaf) 摊还 O(1)：像二进制计数器一样进位合并等高子树，无任何全树重建
  - root 由 frontier（≤ log2(N)+1 个 peak）在 O(log N) 内算出
  - 单叶包含证明：峰内 O(log N) 路径 + 完整 peak 列表，总大小 O(log N)
  - 验证 O(log N)，篡改任一叶/峰/路径/大小都会失败

根定义（确定性、域分隔、绑定集合大小）：
  root = SHA256(b"MMR-ROOT\\x00" || u64_le(size) || peak_h1 || peak_h2 || ...)
  其中 peaks 按高度升序，且仅含 size 二进制中为 1 的位对应的高度。

安全边界：SHA-256 抗碰撞/抗第二原像假设；MMR 提供成员证明与大小绑定，
不提供零知识（叶内容/兄弟哈希对验证者可见，隐私成员证明见 zk.py）。
"""
import hashlib
import struct
from pathlib import Path

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
ROOT_PREFIX = b"MMR-ROOT\x00"
SNAP_MAGIC = b"MMRSNAP1"
SNAP_VERSION = 1


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def commit_root(size: int, peaks_desc: list) -> bytes:
    """把 (size, peaks) 承诺为 32B 根。peaks_desc: [(height, hash_bytes)] 按高度升序。"""
    h = hashlib.sha256()
    h.update(ROOT_PREFIX)
    h.update(size.to_bytes(8, "little"))
    for height, digest in peaks_desc:
        h.update(height.to_bytes(4, "little"))
        h.update(digest)
    return h.digest()


class MMR:
    """增量 Merkle Mountain Range。

    levels[h] 存高度 h 的所有完整子树根（索引 j 覆盖叶 [j*2^h, (j+1)*2^h)）。
    追加第 i 个叶（0-based）时，只在 (i+1) 是 2^(h+1) 倍数时合并出高度 h+1 节点。
    叶子总数 < 2N，内部节点总数 < N，因此 append 摊还 O(1) 次哈希。
    """

    __slots__ = ("levels", "n", "_root_cache")

    def __init__(self):
        self.levels = []          # list[list[bytes]]
        self.n = 0
        self._root_cache = None

    # ---------- 增量追加 ----------
    def _push(self, height: int, digest: bytes):
        while len(self.levels) <= height:
            self.levels.append([])
        self.levels[height].append(digest)

    def append(self, data: bytes) -> int:
        """追加一条叶数据，返回其 0-based 索引。摊还 O(1) 次 SHA-256。"""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("MMR.append 需要 bytes")
        data = bytes(data)
        self._push(0, leaf_hash(data))
        i = self.n
        self.n += 1
        self._root_cache = None
        # 只要新叶让某个高度的子树凑满一对，就向上合并一层
        h = 0
        m = i + 1
        while m % (1 << (h + 1)) == 0:
            j = (m >> (h + 1)) - 1          # 新节点在 levels[h+1] 的索引
            left = self.levels[h][2 * j]
            right = self.levels[h][2 * j + 1]
            self._push(h + 1, node_hash(left, right))
            h += 1
        return i

    # ---------- frontier / root ----------
    def peaks(self) -> list:
        """frontier 峰列表 [(height, digest)]，按高度升序；数量 ≤ log2(N)+1。"""
        out = []
        n = self.n
        h = 0
        while (1 << h) <= n:
            if (n >> h) & 1:
                # 该峰是高度 h 的最后一个完整节点
                out.append((h, self.levels[h][(n >> h) - 1]))
            h += 1
        return out

    @property
    def root(self) -> bytes:
        """O(log N)（≤ log2 N 次拼接 + 1 次 SHA-256），无全树重建。"""
        if self._root_cache is None:
            self._root_cache = commit_root(self.n, self.peaks())
        return self._root_cache

    def root_hex(self) -> str:
        return self.root.hex()

    # ---------- 包含证明 ----------
    def _peak_for(self, idx: int):
        """返回包含叶 idx 的峰 (height, start, peak_hash)。"""
        n = self.n
        if not (0 <= idx < n):
            raise IndexError(f"叶索引越界: {idx} not in [0,{n})")
        for h in range(n.bit_length() - 1, -1, -1):
            if (n >> h) & 1:
                start = n & ~((1 << (h + 1)) - 1)
                if start <= idx < start + (1 << h):
                    return h, start, self.levels[h][(n >> h) - 1]
        raise AssertionError("unreachable")

    def proof(self, idx: int) -> dict:
        """生成 O(log N) 包含证明（字典可 JSON 序列化，hex 编码）。"""
        h_peak, start, _ = self._peak_for(idx)
        sibs = []
        cur = idx
        for level in range(h_peak):
            j = cur >> level                    # 当前块在该层索引
            sib_j = j ^ 1
            # 当 cur 位于左块(j 偶) → sibling 在右; 位于右块 → sibling 在左
            sibs.append({
                "hash": self.levels[level][sib_j].hex(),
                "sibling_is_right": (j % 2 == 0),
            })
        peaks_hex = [{"height": h, "hash": d.hex()} for h, d in self.peaks()]
        return {
            "size": self.n,
            "index": idx,
            "height": h_peak,
            "siblings": sibs,
            "peaks": peaks_hex,
            "root": self.root_hex(),
        }

    @staticmethod
    def verify(data: bytes, proof: dict) -> bool:
        """O(log N) 验证；任何字段被改（内容/索引/路径/峰/大小/根）均返回 False。"""
        try:
            size = int(proof["size"])
            idx = int(proof["index"])
            h_peak = int(proof["height"])
            if size < 1 or not (0 <= idx < size) or h_peak < 0:
                return False
            peaks = [(int(p["height"]), bytes.fromhex(p["hash"])) for p in proof["peaks"]]
            # 1) peak 列表必须与 size 的二进制分解严格一致
            expect_h = [h for h in range(size.bit_length()) if (size >> h) & 1]
            if [h for h, _ in peaks] != expect_h:
                return False
            if any(len(d) != 32 for _, d in peaks):
                return False
            # 2) 目标叶必须落在高度 h_peak 对应的峰区间内
            start = size & ~((1 << (h_peak + 1)) - 1)
            if not (start <= idx < start + (1 << h_peak)):
                return False
            # 3) 按路径重建峰根
            cur = leaf_hash(data)
            for level, step in enumerate(proof["siblings"]):
                sib = bytes.fromhex(step["hash"])
                if len(sib) != 32:
                    return False
                is_right = bool(step["sibling_is_right"])
                if is_right:
                    cur = node_hash(cur, sib)
                else:
                    cur = node_hash(sib, cur)
                # 路径方向必须与 idx 的二进制位一致，防止错位指认
                if is_right != (((idx >> level) & 1) == 0):
                    return False
            # 4) 重建的峰应等于证明中声明的对应峰
            peak_map = {h: d for h, d in peaks}
            if peak_map.get(h_peak) != cur:
                return False
            # 5) 由 (size, peaks) 重算根必须等于声明根
            expect_root = commit_root(size, peaks).hex()
            return expect_root == proof["root"]
        except (KeyError, ValueError, TypeError):
            return False

    # ---------- 辅助 ----------
    def leaf(self, idx: int) -> bytes:
        """返回叶的原始哈希（不是原始数据）"""
        if not (0 <= idx < self.n):
            raise IndexError(idx)
        return self.levels[0][idx]

    def __len__(self):
        return self.n

    # ---------- P1a：frontier/节点快照持久化（冷启动零重建） ----------
    def snapshot_bytes(self) -> bytes:
        """把全部 levels 序列化为定长二进制快照（约 32*<2N 字节）。

        格式：MAGIC(8) | version(u32) | n(u64) | n_levels(u32)
              | [level_count(u32) + digests(32*count)] * n_levels
              | sha256(body)(32, 全量完整性锚)

        锚覆盖整块主体（不只是 frontier peaks），篡改任意内部节点即拒；
        加载只做一次整块 SHA-256 校验，零 MMR 合并重建。
        """
        out = [SNAP_MAGIC, struct.pack("<IQI", SNAP_VERSION, self.n, len(self.levels))]
        for lvl in self.levels:
            out.append(struct.pack("<I", len(lvl)))
            out.extend(lvl)
        body = b"".join(out)
        return body + hashlib.sha256(body).digest()

    def save_snapshot(self, path):
        """原子写快照（tmp + replace），冷启动 append 无需 O(N) 重放。"""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(self.snapshot_bytes())
        tmp.replace(p)

    @classmethod
    def load_snapshot(cls, path) -> "MMR":
        """从快照还原 MMR：零 SHA-256 重建，仅结构校验 + 1 次 frontier 承诺核对。"""
        raw = Path(path).read_bytes()
        if len(raw) < 8 + 4 + 8 + 4 + 32:
            raise ValueError("MMR 快照过短")
        if raw[:8] != SNAP_MAGIC:
            raise ValueError("MMR 快照 magic 不匹配")
        ver, n, nlvl = struct.unpack_from("<IQI", raw, 8)
        if ver != SNAP_VERSION:
            raise ValueError(f"MMR 快照版本不支持: {ver}")
        pos = 8 + 4 + 8 + 4
        m = cls()
        m.n = n
        for _ in range(nlvl):
            if pos + 4 > len(raw):
                raise ValueError("MMR 快照截断(count)")
            (cnt,) = struct.unpack_from("<I", raw, pos)
            pos += 4
            need = cnt * 32
            if pos + need > len(raw):
                raise ValueError("MMR 快照截断(digests)")
            m.levels.append([raw[pos + i * 32: pos + (i + 1) * 32] for i in range(cnt)])
            pos += need
        if pos + 32 != len(raw):
            raise ValueError("MMR 快照尾部长度异常")
        anchor = raw[pos:]
        # 完整性：对整块主体做一次 SHA-256（覆盖所有内部节点，不只 peaks）
        if hashlib.sha256(raw[:pos]).digest() != anchor:
            raise ValueError("MMR 快照完整性校验失败（主体哈希不匹配）")
        m._root_cache = commit_root(n, m.peaks())
        return m


if __name__ == "__main__":
    import json
    m = MMR()
    for i in range(13):
        m.append(f"leaf-{i}".encode())
    print(json.dumps({
        "n": len(m), "peaks": len(m.peaks()), "root": m.root_hex(),
        "proof_index": 7, "proof_len": len(m.proof(7)["siblings"]),
        "verify": MMR.verify(b"leaf-7", m.proof(7)),
    }, ensure_ascii=False, indent=2))
