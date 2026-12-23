# receipts-plus

> Stars are free. Receipts aren't. — 星是免费的，实锤不是。

一个从「给开源许可证称重测谎」演化来的攻守工具集。它源于对一个真实项目的七层递归盘问：
[MIT + NO CLAUDE License](https://github.com/the-shop/mitnc)（MITNC），一份 4KB、14 秒推完、
两天 14,166 星的抗议性许可证。盘问的结论是——**它是一面旗（signal），不是一道闸（gate）。**
于是我们做了闸门，又做了让「破解闸门」这件事本身留证据的那一层。

---

## 三个组件

| 组件 | 作用 | 一句话 |
|---|---|---|
| `receipts.py`（见 releases） | 称重 / 测谎 / 判决 | 给许可证算「一颗星换多少实质内容」 |
| `gate.py` | 反伪装三层闸门 | 交付瞬间做决策：放行也带指纹 |
| `erasure.py` | **清洗即证据** | 你抹掉水印的那一刻，就证明你抹过 |

---

## 核心突破：把软肋反转成传感器

传统水印的死穴：对方一次 `filter` 就能抹掉所有零宽字符，溯源失效。
我们不再追求「不可抹除」（那必输），而是三层证据：

```
L1  显性诱饵水印（零宽）   —— 故意让你抹掉
L2  可见内容指纹（sha256） —— 抹零宽不改变它
L3  接收方风格标记          —— 锁定是哪一份交付
```

检验时用 L2/L3 反查签发库，看 L1 是否还在：

| 判定 | 含义 | 强度 |
|---|---|---|
| `PRISTINE` | 诱饵还在，未清洗，直接溯源 | 强 |
| **`STRIPPED`** | **诱饵没了但 exact 指纹命中 → 抹除动作本身成为证据** | 强（exact）／弱（词频近邻） |
| `AMBIGUOUS` | 精确或近邻指纹命中多个接收方 → 拒绝指认，防张冠李戴 | 无（不指认） |
| `UNKNOWN` | 内容被深度改写/重编码或从未签发 | 无（诚实软肋） |

实现：`core.py` 收敛唯一编解码/指纹实现，状态以 append-only JSONL + 指纹哈希索引存储（O(N) 追加、O(1) 反查）。
`tests/test_receipts.py` 为历史修复过的 bug 提供回归护栏（`pytest -q tests/test_receipts.py`）。

实测（可复跑，`examples/erasure_sim.json`）：

```
原样泄露          → PRISTINE   溯源至 ClaudeBot/1.0
抹除全部零宽字符  → STRIPPED   清洗阳性，锁定接收方
抹零宽 + 改一词    → UNKNOWN    深度改写，无法溯源（软肋，如实标注）
```

## 快速开始

```bash
# 无第三方依赖，Python 3.8+
python erasure.py simulate           # 跑三态对抗推演
python erasure.py issue --recipient "ClaudeBot/1.0"   # 签发一份带证据的内容
python erasure.py inspect --text "$(python erasure.py ...)"  # 检验一份疑似泄露文本

python gate.py simulate              # 六场景闸门对抗推演
python gate.py check --ua "ClaudeBot/1.0" --ip "203.0.113.9"
```

状态库 `.erasure_issued.json` / `.erasure_chain.json` 在本地运行时生成，已加入 `.gitignore`。

---

## 诚实边界

- 这是**文本/技术层证据，不是法律意见**。
- 改写内容、重新编码、换表达可绕过精确指纹；鲁棒指纹（simhash）只能缓解，不能消除。
- 对抗系统里，任何声称「100% 拦截」的工具都是不可信的。本工具的价值是把绕过成本从 0 抬高，而非绝对防御。
- 判决对象 MITNC 的文本事实来自其公开仓库；星数/采用数为 2026-12 快照，非实时。

## 第二幕：Receipt Protocol —— 对人是 MIT，对模型收费

> 开源铺了三十年的路，闭源坐着收钱。我们不掀桌，也不喊口号，而是带着一张**可离线验证的回执**协商许可。

从「清洗即证据」延伸出的第二条线：把「先承诺 → 后探测 → 可核验」做成一套面向开源作者的**许可清算工具链**（`receipt-claim/1` / `receipt-collect/1`）。

```
L0 先承诺   每条高熵 canary 写入增量 MMR，公开 root（可打进 Git 提交/透明日志）
L1 披露     只给需要的那一条 + O(log N) 包含证明；离线可验，改任一字节即拒
L2 后探测   对输出做 canary 扫描 + 对照实验（排除 RAG/用户输入/网页转载）
L3 清算     透明报价 → 许可协商函（30 天纠错窗口）→ 升级阶梯 → 已清算凭证 → 作者分成
```

| 文件 | 作用 |
|---|---|
| `mmr.py` | 增量 Merkle Mountain Range，追加摊还 O(1)、取根/证明 O(log N) |
| `receipt_claim.py` | canary、登记处、`build_bundle` / `verify_bundle` / `claim_letter` |
| `probe.py` | 可复现探测协议；无 API Key 时诚实返回 `NOT_PROBED`，绝不伪造输出 |
| `leaderboard.py` | 榜单准入闸：只收录「已验证 + 窗口期满 + 无异议 + 阶段达 BOARD」 |
| `collect.py` | 上门清算：透明报价、协商函、四级升级、已清算凭证、作者分成 |
| `rct.py` | 统一 CLI，`python rct.py demo` 一键跑通 90 天全流程（离线模拟） |

实测（`python rct.py demo`，可复跑）：

```
登记 5000 条 canary  250.49ms (0.05ms/条)   单条披露验证 50.4µs   canary 扫描 5.35µs
验证链(证据/报价/升级/结算) 全绿              窗口未满时榜单准入 0 条，推进到 BOARD 后 1 条
报价公式 min(500+200*H+100*D, 50000) → 全程可复算
```

**硬护栏**（写进代码，不是口号）：未过 `verify_bundle` 一律不开单、不发函；纠错窗口未满或阶段未达 BOARD 一律不上榜；对外文本含威胁措辞即拦截；不以曝光换钱。

**诚实边界**：命中 canary 只证明「输出命中」，不等于「权重训练用了全文」；这不是 zk-SNARK，也不构成法律意见，正式主张前请执业律师复核。详见 `docs/LEGAL_BOUNDARIES.md` 与 `docs/90DAY_PLAYBOOK.md`。

## License

MIT —— 保持 OSI 认证，这正是与 MITNC 的关键差别。
