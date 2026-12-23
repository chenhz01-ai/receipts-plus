# 谁吃了开源 · 回执榜

版本 `receipt-board/1` · 截至 2027-02-21 · 收录 1 / 排除 0

| 模型 | 已验证命中 | 涉及文档 | 证据锚 |
|---|---|---|---|
| SIMULATED-CLOSED-MODEL (dry-run, NOT a real probe) | 1 | core.py | `eb7587e2c5503237` |

## 排除项（未给纠错机会或证据不足，一律不点名）


## 边界

命中 canary 只证明输出命中，不直接等于权重训练；榜单仅收录已过纠错窗口且无异议的已验证项。

## 验证

`python -c "import json,receipt_claim,collect; b=json.load(open('bundle.json')); print(receipt_claim.verify_bundle(b))"`

本榜单不构成法律意见。
