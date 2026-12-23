#!/usr/bin/env python3
"""store_sqlite.py — 用 stdlib sqlite3 根治 R10 双文件非原子（可选后端，零破坏）

第一性原理：R10 的根因是「两个独立文件顺序写，崩溃在中间 → 两库不一致」。
根治不是「让两个文件原子」（跨文件无法原子），而是「让两条记录进同一个事务」。
SQLite 的 WAL 模式提供 ACID 事务 + 崩溃恢复，且是 Python stdlib 自带，零新依赖。

设计：
  - 单库两表：chain(seq,ts,event,payload,prev_hash,hash) + issued(token,recipient,visible_fp,robust_fp,ts,seq)
  - issue 的两条写入放在同一个 BEGIN...COMMIT 事务 → 要么都在，要么都不在
  - 兼容层：issue_atomic() 返回与 erasure.issue() 相同的字段结构
  - 不替换默认 JSONL 路径（可选开关），保持向后兼容
"""
import hashlib
import json
import sqlite3
import time
from pathlib import Path


class SqliteStore:
    def __init__(self, db_path, wal=True):
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), isolation_level=None)
        if wal:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()

    def _init_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS chain (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL, event TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL, hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS issued (
                token TEXT PRIMARY KEY, recipient TEXT NOT NULL,
                visible_fp TEXT NOT NULL, robust_fp TEXT NOT NULL,
                expected_decoys INTEGER NOT NULL, ts TEXT NOT NULL, seq INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_issued_vfp ON issued(visible_fp);
            CREATE INDEX IF NOT EXISTS idx_issued_recipient ON issued(recipient);
        """)

    def issue_atomic(self, token, recipient, visible_fp, robust_fp, expected_decoys=1, event="ISSUE"):
        """两条写入同一事务：崩溃 Either both or neither（根治 R10）"""
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT seq,hash FROM chain ORDER BY seq DESC LIMIT 1").fetchone()
            seq = (row[0] + 1) if row else 1
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            prev_hash = row[1] if row else "0" * 16
            payload = json.dumps({"token": token, "recipient": recipient, "event": event},
                                 sort_keys=True, ensure_ascii=False)
            rec = {"seq": seq, "ts": ts, "event": event, "payload": payload, "prev_hash": prev_hash}
            h = hashlib.md5(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
            conn.execute("INSERT INTO chain(seq,ts,event,payload,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                         (seq, ts, event, payload, prev_hash, h))
            conn.execute("INSERT INTO issued(token,recipient,visible_fp,robust_fp,expected_decoys,ts,seq) "
                         "VALUES(?,?,?,?,?,?,?)",
                         (token, recipient, visible_fp, robust_fp, expected_decoys, ts, seq))
            conn.execute("COMMIT")
            return {"seq": seq, "ts": ts, "hash": h}
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def issued_dict(self):
        rows = self.conn.execute("SELECT token,recipient,visible_fp,robust_fp,expected_decoys,ts,seq FROM issued").fetchall()
        return {r[0]: {"recipient": r[1], "visible_fp": r[2], "robust_fp": r[3],
                       "expected_decoys": r[4], "ts": r[5], "seq": r[6]} for r in rows}

    def by_vfp(self, vfp):
        rows = self.conn.execute("SELECT token,recipient,visible_fp,robust_fp,expected_decoys,ts,seq "
                                 "FROM issued WHERE visible_fp=?", (vfp,)).fetchall()
        return {r[0]: {"recipient": r[1], "visible_fp": r[2], "robust_fp": r[3],
                       "expected_decoys": r[4], "ts": r[5], "seq": r[6]} for r in rows}

    def chain_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM chain").fetchone()[0]

    def verify_chain(self):
        rows = self.conn.execute("SELECT seq,ts,event,payload,prev_hash,hash FROM chain ORDER BY seq").fetchall()
        broken = []
        for i, r in enumerate(rows):
            rec = {"seq": r[0], "ts": r[1], "event": r[2], "payload": r[3], "prev_hash": r[4]}
            h = hashlib.md5(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
            if h != r[5]:
                broken.append(r[0])
            if i > 0 and r[4] != rows[i-1][5]:
                broken.append(r[0])
        return {"records": len(rows), "broken": sorted(set(broken)), "intact": not broken}

    def close(self):
        self.conn.close()
