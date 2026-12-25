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

---

## 第三幕：Program Provenance —— 给精密程序留可复算的痕迹

> 文本 canary 能被改写抹掉，程序却会留下结构。把「我跑过这段代码」从口头主张升级为**可离线复算的执行回执**。

从文本痕迹升维到程序执行痕迹（`provenance/1.1`）：

```
enroll(name, source)  逐函数抽 AST 骨架叶 → 写进增量 MMR → 承诺 program_root
attest(ctx)           运行期产出 UNLICENSED_RUN 凭证（HMAC + 协议字段 + root）
verify(receipt, secret, expected_root)  验 HMAC/协议/字段/跨程序 root 锚定
match(source)         精确 shingle Jaccard 判决；短骨架 TOO_SHORT、近分 AMBIGUOUS
```

| 文件 | 作用 |
|---|---|
| `provenance.py` | `BuildRegistry` / `Probe` / 函数级 AST 骨架承诺 + 精确判决内核 |
| `provenance_demo.py` | 洗白对抗演示（抠单函数、改变量名、重排）→ `provenance_demo_result.json` |
| `rebuttal.py` | 一条命令现场算出反驳证据包 → `rebuttal_result.json`（负样本/最坏反例/动态审计/绕过矩阵/pytest 现场输出 + 源码 sha256） |

实测（`python rebuttal.py`，全部现场计算，无自述）：

```
函数级负样本 166 对     0 误报（文件级 0.2812 → 函数级更低；v1.1 改精确 Jaccard + MIN_SHINGLES=40）
动态审计                 0 个文件/网络/子进程/exec 事件（sysconfig.get_platform 无只读查询副作用）
绕过矩阵 A时钟/B无密钥/C源码变/D跨程序   可防全拒；完全控环境读密钥自签不可防（如实披露）
旧内核回归               42 passed，向后兼容
```

**自我证伪链**：v1.0 用函数级 MinHash 在 29 shingle 上误报 0.6094 → 实测推翻 → v1.1 换精确 Jaccard + `MIN_SHINGLES=40`，误报归零。这就是「较真」不是「自述」。

**诚实边界**：`UNLICENSED_RUN` 证明「该程序结构匹配」，不等于「训练用了全文」；完全控环境（读内存/密钥/code）下纯软件无法防自签——信任根必须外置，见第四幕。

---

## 第四幕：External Trust Anchor —— 信任根出操作系统 + 故障域独立性

> 对手若能读光你这台机器的内存、密钥、时钟，纯软件里的「证明」锚在哪？答案：把不可伪造的锚挪到被控环境之外，并让「可发现性/可复算性」不依赖任何单一诚实主体。

两条正交轴：**零侵入降解实测**（信任根位置）与**故障域独立性**（共因排除）（`anchor/1` + `fault-domain/1`）：

| 文件 | 作用 |
|---|---|
| `anchor.py` | 零侵入 4 条原子承诺（`no_open`/`no_socket`/`no_subprocess_exec`/`no_pii`）+ 可重入 `capture_audit` + `HashChain` 时间单向性 + `AnchorL0/L1/L2` + `SimulatedTpmProvider` |
| `anchor_rebuttal.py` | 零侵入降解 + 「公平 AI 买通」实验 → `anchor_rebuttal_result.json` |
| `fault_domain.py` | 名义 N vs 有效独立故障域 + `MIN_INDEPENDENCE=2` + 对比排除共因 + 采样需求 → `fault_domain_rebuttal_result.json` |
| `fault_domain_rebuttal.py` | 共因买通消融 + 时间源/云/CA/辖区对比排除实证 |

实测（可复跑）：

```
零侵入降解   L0 4/4、L1_attest(离线生成) 4/4 → L1_submit / L2 3/4
             唯一让渡 no_open；定理：信任根在 OS 外 ⇒ 必经 syscall ⇒ audit ≥ 1 事件（定义互斥，非缺陷）
公平 AI 买通 把 AI 当信任根 → 被买通则伪造不可证伪；降格为被同一地基约束的可核对节点 → B1..B3 全 REFUTED
             信服众人靠「多方独立镜像 + 时间单向性 + 公开可复算」，不靠 AI 诚实
故障域门槛   ≥2 且不共享故障域，独立性才生效；名义 N=5 照算，并列「有效独立数」一本账
对比排除     共享云/CA/辖区/运营方任一 → 有效独立数与击溃成本从 5 坍到 1；全独立保 5
采样公式     M=ceil(ln(alpha)/ln(p))，且只对有效独立域有效；共因买通 3/5，剩 2 诚实链仍证伪
旧内核回归   54 passed，向后兼容
```

**诚实边界**：`SimulatedTpmProvider` 是最小 OS 触达代理（非真硬件隔离）；镜像为单进程模拟（不证物理/运营独立性）；信任不会消失，只会转移（L1→日志方、L2→芯片厂商），故须多方独立镜像摊薄。

---

## 其他模块

| 文件 | 作用 |
|---|---|
| `store_sqlite.py` | 可选 SQLite（WAL）原子后端，根治双文件非原子；默认仍走 JSONL，零破坏向后兼容 |

## License

MIT —— 保持 OSI 认证，这正是与 MITNC 的关键差别。
