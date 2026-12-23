# 90 天落地剧本（可复跑 + 每步留证据）

> 原则：**小步，但每一步都留证据**。日历 90 天无法在一次会话内流逝，因此本仓把每一步「现在能执行的动作」全部落地为可运行代码与产物；依赖真实模型 API / 对方答复 / 律师复核的部分，做成带明确触发条件的脚手架，绝不伪造。

## 状态总览

| 阶段 | 剧本动作 | 落地状态 | 证据 / 触发条件 |
|---|---|---|---|
| **D1–D14 立地基** | 开源发布 `receipt-claim/1`；选真实文档埋 canary；root 打进 Git 提交 | ✅ 已落地 | `rct.py` / `receipt_claim.py` / `mmr.py`；`examples/claim_demo/REGISTRY_ROOT.txt`；本仓 Git 提交即公开时间戳 |
| **D15–D35 做实验** | 对公开模型做固定协议探测 + 对照组 | 🟡 脚手架就绪，未真跑 | `probe.py`：设 `RECEIPTS_PROBE_URL/KEY/MODEL` 即真调用；无 Key 返回 `NOT_PROBED`，**不伪造输出** |
| **D36–D55 发榜单** | 只公布已验证 + 过纠错窗口的命中 | ✅ 准入闸已落地（榜单内容待真实实验） | `leaderboard.py`；窗口未满或阶段未达 BOARD → 强制排除 |
| **D56–D90 谈第一单** | 上门许可协商 + 合规通道 | ✅ 工具链已落地（待真实命中触发） | `collect.py`：`quote` / `make_invoice` / `outreach_letter` / `advance_escalation` / `settle` / `split` |

## 一键复跑（离线闭环，明确标注 SIMULATED）

```bash
python rct.py demo --out examples/claim_demo
python -m pytest -q tests/          # 28 passed
```

`examples/claim_demo/` 内含完整证据链：埋 canary 的真实文档、`REGISTRY_ROOT.txt`、`bundle.json`、`invoice.json`、`outreach_letter.md`、`escalation.json`、`board_before_window.json`（0 条）、`BOARD.md`（1 条）、`settlement.json`、`split.json`、`DEMO_REPORT.json`。

## 上门收钱（D56–D90）怎么工作 —— 重点

这不是一封威胁信，而是一条**可核验、能升级、能结算**的闭环：

1. **透明报价**：`min(500 + 200*H + 100*D, 50000)` USD，H=已验证命中数、D=独立文档数。任何人可用同一输入复算，杜绝漫天要价。
2. **许可协商函**：事实 + 证据包哈希 + 报价 + **30 天纠错窗口**（允许对方用 RAG/用户输入/网页转载解释，核实即撤回）。
3. **四级升级阶梯**：`NOTICE → REMINDER → BOARD → COUNSEL`，每级等待窗口期满、每步锚定 `bundle_sha256`、**禁止跳级**、有异议禁止上榜。
4. **榜单准入闸**：只有「验证通过 + 窗口满 + 无异议 + 阶段达 BOARD」才上榜，其余进 `excluded` 写明原因。
5. **合规通道与结算**：对方付款即签发 `receipt-settle/1`「已清算」凭证（可公开验证），作为其来源合规证明；按 `author_share=0.70` 自动分账给作者与清算所。

**硬护栏**：未过 `verify_bundle` 不开单不发函；对外文本含威胁措辞即拦截；不以曝光相要挟；不公开点名未经核实。

## 真正进入 D15 需你提供的外部条件

- 真实模型端点（OpenAI 兼容）：`RECEIPTS_PROBE_URL`、`RECEIPTS_PROBE_KEY`、`RECEIPTS_PROBE_MODEL`；
- 目标公开模型与已埋 canary 的真实文档清单；
- 正式主张前的执业律师复核。
