#!/usr/bin/env python3
"""test_sqlite_atomic.py — 证明 SQLite 事务根治 R10 双文件非原子"""
import sys
from pathlib import Path
import pytest

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "gate"))
import store_sqlite


def test_atomic_commit_both_tables(tmp_path):
    st = store_sqlite.SqliteStore(tmp_path / "a.db")
    r = st.issue_atomic("NC-1", "alice", "vfp1", "rfp1")
    assert st.chain_count() == 1
    assert st.issued_dict()["NC-1"]["recipient"] == "alice"
    assert st.verify_chain()["intact"]
    st.close()


def test_crash_rollback_neither_table(tmp_path):
    """注入：issued 插入违反 PRIMARY KEY（模拟写到一半崩溃）→ 事务回滚，chain 也不留残记录（R10 根治证据）"""
    st = store_sqlite.SqliteStore(tmp_path / "b.db")
    st.issue_atomic("NC-2", "alice", "vfp1", "rfp1")  # 先占住 token NC-2
    before_chain = st.chain_count()
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        st.issue_atomic("NC-2", "bob", "vfp2", "rfp2")  # 重复 token → issued 插入失败
    assert st.chain_count() == before_chain, "chain 残留了半条记录 → R10 未根治"
    assert st.issued_dict()["NC-2"]["recipient"] == "alice", "issued 被部分覆盖"
    assert st.verify_chain()["intact"]
    st.close()


def test_by_vfp_index_and_multi_recipient(tmp_path):
    st = store_sqlite.SqliteStore(tmp_path / "c.db")
    for i in range(3):
        st.issue_atomic(f"NC-{i}", f"agent-{i}", "shared-vfp", "rfp")
    hits = st.by_vfp("shared-vfp")
    assert len(hits) == 3  # 多接收方同 vfp 保留全部，供 AMBIGUOUS 判定
    st.close()


def test_wal_mode_enabled(tmp_path):
    st = store_sqlite.SqliteStore(tmp_path / "d.db", wal=True)
    mode = st.conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode == "wal"
    st.close()
