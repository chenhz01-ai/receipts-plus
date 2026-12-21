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

| 判定 | 含义 |
|---|---|
| `PRISTINE` | 诱饵还在，未清洗，直接溯源 |
| **`STRIPPED`** | **诱饵没了但指纹命中 → 有人刻意清洗过 → 抹除动作本身成为证据，并锁定接收方** |
| `REWRITTEN` / `UNKNOWN` | 内容被改写/重编码，精确指纹失配（诚实软肋） |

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

## License

MIT —— 保持 OSI 认证，这正是与 MITNC 的关键差别。
