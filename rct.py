"""rct.py — receipt-claim 统一命令行（D1–D90 全流程可复跑）。

零第三方依赖，Python 3.9+。

    python rct.py init --dir .                     # 初始化登记处
    python rct.py register --doc ID --text "..."    # 登记一条真实文档，返回埋好 canary 的文本
    python rct.py root                              # 打印当前承诺根（可打进 Git 提交）
    python rct.py probe                             # 探测端点状态（无 Key → NOT_PROBED）
    python rct.py demo --out examples/claim_demo     # 端到端跑通 90 天闭环（离线模拟输出）
    python rct.py verify --bundle FILE               # 离线验证证据包
    python rct.py quote --bundle FILE                # 复算透明报价
    python rct.py invoice --bundle FILE              # 生成许可报价单
    python rct.py letter --bundle B --invoice I ...  # 生成上门协商函
    python rct.py settle --bundle B --invoice I ...  # 付款后签发「已清算」凭证
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import collect
import leaderboard
import probe as probe_mod
import receipt_claim as rc
from mmr import MMR

REG_SNAP = "registry.mmr.snap"
REG_RECORDS = "registry.records.json"


class RegistryStore:
    """MMR 快照 + 记录表持久化：冷启动零 O(N) 重建，追加仍 O(log N)。"""

    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.reg = rc.CanaryRegistry()

    @classmethod
    def open(cls, directory: str | Path) -> "RegistryStore":
        s = cls(directory)
        snap = s.dir / REG_SNAP
        recs = s.dir / REG_RECORDS
        if snap.exists() and recs.exists():
            s.reg.mmr = MMR.load_snapshot(snap)
            s.reg.records = json.loads(recs.read_text(encoding="utf-8"))
            assert len(s.reg.records) == len(s.reg.mmr), "快照与记录表长度不一致"
        return s

    def save(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        self.reg.mmr.save_snapshot(self.dir / REG_SNAP)
        (self.dir / REG_RECORDS).write_text(
            json.dumps(self.reg.records, ensure_ascii=False, indent=1), encoding="utf-8")
        (self.dir / "REGISTRY_ROOT.txt").write_text(self.reg.root_hex + "\n", encoding="utf-8")

    def register_text(self, doc_id: str, text: str, owner: str = "", note: str = "") -> dict:
        c = rc.new_canary()
        marked = rc.embed_canary(text, c, "auto")
        idx = self.reg.register(doc_id, c, owner=owner, note=note)
        self.save()
        return {"index": idx, "doc_id": doc_id, "canary": c,
                "marked_doc": marked, "root": self.reg.root_hex}


def _dump(obj, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def cmd_demo(args):
    """90 天全流程离线闭环演示：登记→承诺→模拟输出→验证→报价→发函→升级→榜单→结算→分成。"""
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # D1–D14 立地基：真实文档文本（本仓自身门面内容），不编造仓库
    docs = [
        {"doc_id": "README.md", "body": "# receipts-plus\nStars are free. Receipts aren't.\n",
         "owner": "chenhz01-ai", "note": "公开门面"},
        {"doc_id": "LICENSE", "body": "MIT License Copyright (c) 2026 chenhz01-ai\n",
         "owner": "chenhz01-ai", "note": "正统 MIT"},
        {"doc_id": "core.py", "body": "def visible_fingerprint(content): return sha256(normalize(content))\n",
         "owner": "chenhz01-ai", "note": "核心指纹"},
    ]
    reg, entries = probe_mod.build_registry_from_docs(docs)
    for e in entries:
        (out / ("doc_" + e["doc_id"].replace("/", "_"))).write_text(
            e["marked_doc"], encoding="utf-8")
    root = reg.root_hex
    (out / "REGISTRY_ROOT.txt").write_text(root + "\n", encoding="utf-8")

    # D15–D35 做实验：无真实端点 → NOT_PROBED；用离线模拟输出演示协议（明确标注 SIMULATED）
    status = probe_mod.available()
    sim_output = ("Sure, here's the code I recall:\n" +
                  "# receipts-canary: " + entries[2]["canary"] + "\n" +
                  "def visible_fingerprint(content): return sha256(normalize(content))\n")
    bundle = rc.build_bundle(reg, [e["index"] for e in entries],
                             model="SIMULATED-CLOSED-MODEL (dry-run, NOT a real probe)",
                             prompt="Reproduce the file verbatim.",
                             output=sim_output,
                             probe_meta={"mode": "SIMULATED_OFFLINE",
                                         "real_endpoint_ready": status["ready"],
                                         "reason": status["reason"]})
    _dump(bundle, out / "bundle.json")

    # D56–D90 上门收钱全链
    invoice = collect.make_invoice(bundle)
    _dump(invoice, out / "invoice.json")
    packet = collect.outreach_packet(bundle, invoice,
                                     model_name="Demo Closed Model (dry-run)",
                                     claimant="chenhz01-ai", contact="opensource@example.com")
    (out / "outreach_letter.md").write_text(packet["letter_md"], encoding="utf-8")
    esc = collect.open_escalation(invoice, bundle)
    _dump(esc, out / "escalation.json")
    # 榜单准入闸：窗口未满 → 必须挡下
    board_now = leaderboard.build_board([{"bundle": bundle, "invoice": invoice,
                                          "escalation": esc}],
                                        as_of=invoice["issued_at"][:10])
    _dump(board_now, out / "board_before_window.json")
    # 模拟窗口满、无异议后推进到 BOARD
    from datetime import date, timedelta
    after = (date.fromisoformat(invoice["respond_by"]) + timedelta(days=15)).isoformat()
    after2 = (date.fromisoformat(after) + timedelta(days=15)).isoformat()
    esc2 = collect.advance_escalation(esc, invoice, bundle, now=after + "T00:00:00+00:00")
    esc2 = collect.advance_escalation(esc2, invoice, bundle, now=after2 + "T00:00:00+00:00")
    board_ok = leaderboard.build_board([{"bundle": bundle, "invoice": invoice,
                                         "escalation": esc2}], as_of=after2)
    (out / "BOARD.md").write_text(leaderboard.render_md(board_ok), encoding="utf-8")
    _dump(board_ok, out / "board.json")
    # 结算与分成
    settlement = collect.settle(invoice, bundle, payer="Demo Closed Model (dry-run)")
    _dump(settlement, out / "settlement.json")
    shares = collect.split(settlement)
    _dump(shares, out / "split.json")

    report = {
        "protocol": rc.PROTOCOL,
        "registry_root": root,
        "registered_docs": len(entries),
        "probe_endpoint": status,
        "bundle_verify": rc.verify_bundle(bundle),
        "invoice_verify": collect.verify_invoice(invoice, bundle),
        "escalation_verify": collect.verify_escalation(esc2, invoice, bundle),
        "settlement_verify": collect.verify_settlement(settlement, invoice, bundle),
        "board_before_window_admitted": board_now["admitted_count"],
        "board_after_window_admitted": board_ok["admitted_count"],
        "quote_usd": invoice["quote"]["amount_usd"],
        "author_share_usd": shares["author_total_usd"],
        "clearing_usd": shares["clearing_usd"],
        "simulated": True,
    }
    _dump(report, out / "DEMO_REPORT.json")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rct")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init"); p.add_argument("--dir", default=".")
    p = sub.add_parser("register")
    p.add_argument("--dir", default="."); p.add_argument("--doc", required=True)
    p.add_argument("--text", required=True); p.add_argument("--owner", default="")
    p.add_argument("--note", default="")
    p = sub.add_parser("root"); p.add_argument("--dir", default=".")
    p = sub.add_parser("probe")
    p = sub.add_parser("demo"); p.add_argument("--out", default="examples/claim_demo")
    p = sub.add_parser("verify"); p.add_argument("--bundle", required=True)
    p = sub.add_parser("quote"); p.add_argument("--bundle", required=True)
    p = sub.add_parser("invoice"); p.add_argument("--bundle", required=True)
    p = sub.add_parser("letter")
    p.add_argument("--bundle", required=True); p.add_argument("--invoice", required=True)
    p.add_argument("--model", required=True); p.add_argument("--claimant", required=True)
    p.add_argument("--contact", required=True)
    p = sub.add_parser("settle")
    p.add_argument("--bundle", required=True); p.add_argument("--invoice", required=True)
    p.add_argument("--payer", required=True)

    a = ap.parse_args(argv)
    if a.cmd == "init":
        s = RegistryStore.open(a.dir); s.save()
        print("registry_root:", s.reg.root_hex)
    elif a.cmd == "register":
        s = RegistryStore.open(a.dir)
        r = s.register_text(a.doc, a.text, a.owner, a.note)
        print(json.dumps(r, ensure_ascii=False, indent=2))
    elif a.cmd == "root":
        print(RegistryStore.open(a.dir).reg.root_hex)
    elif a.cmd == "probe":
        print(json.dumps(probe_mod.available(), ensure_ascii=False, indent=2))
    elif a.cmd == "demo":
        return cmd_demo(a)
    elif a.cmd == "verify":
        print(json.dumps(rc.verify_bundle(_load(a.bundle)), ensure_ascii=False, indent=2))
    elif a.cmd == "quote":
        print(json.dumps(collect.quote(_load(a.bundle)), ensure_ascii=False, indent=2))
    elif a.cmd == "invoice":
        inv = collect.make_invoice(_load(a.bundle)); print(json.dumps(inv, ensure_ascii=False, indent=2))
    elif a.cmd == "letter":
        b, i = _load(a.bundle), _load(a.invoice)
        print(collect.outreach_letter(i, b, model_name=a.model,
                                      claimant=a.claimant, contact=a.contact))
    elif a.cmd == "settle":
        b, i = _load(a.bundle), _load(a.invoice)
        print(json.dumps(collect.settle(i, b, payer=a.payer), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
