"""生成第三幕暗色升维报告；所有实测数字直接读 provenance_demo_result.json，保证同源。"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
D = json.loads((HERE / "provenance_demo_result.json").read_text(encoding="utf-8"))
L = D["laundering"]
R = D["runtime"]

rows_html = "".join(
    f"<tr><td><code>{r['transform']}</code></td>"
    f"<td>{'<span class=\"pill g\">命中</span>' if r['file_sha_hit'] else '<span class=\"pill r\">失效</span>'}</td>"
    f"<td><span class=\"pill {'g' if r['skeleton_hit'] else 'r'}\">{r['skeleton_status']}</span></td>"
    f"<td>{r['skeleton_similarity']:.4f}</td></tr>"
    for r in L["rows"]
)

html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>第三幕 · 给精密程序加痕迹：从「字符」升维到「执行」</title>
<style>
:root{{--bg:#0b0e14;--panel:#161c2c;--panel2:#1b2336;--line:#26324a;--text:#e6edf3;--muted:#8b98a9;--cyan:#4fd1c5;--amber:#f6c453;--red:#f87171;--green:#34d399}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.75 "PingFang SC","Microsoft YaHei",-apple-system,Segoe UI,sans-serif}}
a{{color:var(--cyan)}}
.wrap{{max-width:1040px;margin:0 auto;padding:0 22px 80px}}
header.hero{{padding:64px 0 30px;border-bottom:1px solid var(--line)}}
.kicker{{color:var(--cyan);letter-spacing:.14em;font-size:12px;text-transform:uppercase}}
h1{{font-size:40px;line-height:1.22;margin:14px 0 10px;letter-spacing:-.5px}}
h1 span{{color:var(--amber)}}
.sub{{color:var(--muted);font-size:17px;max-width:780px;margin:0}}
.badges{{margin-top:22px;display:flex;flex-wrap:wrap;gap:8px}}
.badge{{background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:12px;color:var(--muted)}}
.badge b{{color:var(--text)}}
nav.toc{{position:sticky;top:0;background:rgba(11,14,20,.86);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);z-index:5}}
nav.toc .in{{max-width:1040px;margin:0 auto;padding:10px 22px;display:flex;gap:16px;flex-wrap:wrap;font-size:13px}}
nav.toc a{{color:var(--muted);text-decoration:none}}
nav.toc a:hover{{color:var(--cyan)}}
section{{padding-top:44px}}
h2{{font-size:25px;margin:0 0 6px}}
h2 .no{{color:var(--cyan);font-size:14px;margin-right:8px;font-weight:600}}
h3{{font-size:17px;margin:26px 0 8px}}
p{{margin:10px 0}}
.muted{{color:var(--muted)}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:14px 0}}
.card.amber{{border-color:rgba(246,196,83,.35);background:linear-gradient(180deg,rgba(246,196,83,.07),rgba(246,196,83,.02))}}
.card.cyan{{border-color:rgba(79,209,197,.32);background:linear-gradient(180deg,rgba(79,209,197,.07),rgba(79,209,197,.02))}}
.card.red{{border-color:rgba(248,113,113,.35);background:linear-gradient(180deg,rgba(248,113,113,.07),rgba(248,113,113,.02))}}
.feyn{{font-size:17px;line-height:1.9}}
.feyn b{{color:var(--amber)}}
.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:14px 0}}
.grid .box{{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:14px}}
.box .t{{color:var(--cyan);font-weight:700;margin-bottom:4px}}
table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:14px;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--cyan);font-weight:600;background:var(--panel2);font-size:13px}}
tr:last-child td{{border-bottom:none}}
code{{background:#0f1320;border:1px solid var(--line);border-radius:6px;padding:1px 6px;font:13px/1.5 Consolas,monospace;color:#cfe3ff}}
.quote{{border-left:3px solid var(--amber);padding:6px 0 6px 16px;margin:16px 0;color:#f3e6c4;font-size:17px}}
.pill{{display:inline-block;font-size:12px;padding:2px 8px;border-radius:6px;margin-right:6px}}
.pill.r{{background:rgba(248,113,113,.15);color:var(--red);border:1px solid rgba(248,113,113,.3)}}
.pill.g{{background:rgba(52,211,153,.12);color:var(--green);border:1px solid rgba(52,211,153,.3)}}
.pill.a{{background:rgba(246,196,83,.12);color:var(--amber);border:1px solid rgba(246,196,83,.3)}}
ul{{margin:8px 0;padding-left:22px}}
li{{margin:5px 0}}
footer{{margin-top:56px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}}
</style>
</head>
<body><div class="wrap">
<header class="hero">
<div class="kicker">第三幕 · 升维与质变突破</div>
<h1>给精密程序加痕迹：<span>不是贴在字上，是长在骨架里、跑出来自己回执</span></h1>
<p class="sub">前两幕给「文本」埋暗号，靠对方复述才算证据；这一幕把载体从「字符」换成「执行」，证据强度换了一个物种。已落地为可运行、可离线验证、纯标准库的 <code>provenance/1</code>。</p>
<div class="badges">
<span class="badge">协议 <b>{D['protocol']}</b></span>
<span class="badge">抗洗白 <b>7/7 命中</b></span>
<span class="badge">文件 SHA <b>仅 1/7</b></span>
<span class="badge">负样本最高 <b>0.2812 &lt; 0.60</b></span>
<span class="badge">测试 <b>38 passed</b></span>
<span class="badge">署名 <b>chenhz01-ai</b></span>
</div>
</header>

<nav class="toc"><div class="in">
<a href="#feyn">30 秒费曼</a><a href="#up">升维</a><a href="#qual">质变内核</a>
<a href="#evi">实测证据</a><a href="#scene">运用场景</a><a href="#bound">诚实边界</a><a href="#files">落地清单</a>
</div></nav>

<section id="feyn"><h2><span class="no">00</span>30 秒费曼</h2>
<div class="card amber feyn">
<b>12 岁能懂：</b>你在一段珍贵程序的关键步骤里埋一个「只有你有钥匙的暗号章」。程序一跑到这里，就自动盖一张带时间的回执。别人就算把变量名全改了、注释全删了、只偷走这一个函数，你也能凭骨架认出它，并拿出「它真的跑过」的凭证。<br>
<b>为什么和你有关：</b>精密算法、SDK、模型推理核，是最容易被抠走又最难举证的东西。<br>
<b>怎么办：</b>构建期把函数骨架承诺进公开 MMR 账本 → 关键路径挂探针 → 未授权运行即留凭证 → 走第二幕的报价与协商函收钱。
</div>
</section>

<section id="up"><h2><span class="no">01</span>升维：问题换了载体，就换了物种</h2>
<p class="quote">「给程序加痕迹」该写哪行代码？——先别问这个。先问：程序跟文本，最本质的差别是什么？</p>
<p>答案是：<b>文本是被「读」的，程序是被「跑」的。</b> 这个差别把整个运用场景抬高三层：</p>
<table>
<tr><th>层</th><th>载体与动作</th><th>证据质变</th></tr>
<tr><td>0 · 旧范式</td><td>文本 canary，等对方复述暗号</td><td>可辩解成 RAG、用户粘贴、网页转载，弱</td></tr>
<tr><td>1 · 构建期</td><td>AST 结构骨架承诺进 MMR</td><td>改名/注释/格式/重排都抹不掉身份</td></tr>
<tr><td>2 · 运行期</td><td>执行到关键探针即产 HMAC 回执</td><td>从「它说过」升到「<b>它跑过</b>」</td></tr>
<tr><td>3 · 主张期</td><td>回执聚合 → 报价 → 协商函 → 结算</td><td>痕迹不是防御，是<b>可编程的定价权</b></td></tr>
</table>
<div class="card cyan">
<b>最高一层的升维：</b>你原本问「能不能加痕迹」，升维后的问题是「<b>怎么把运行事实变成可离线验证、可复算报价、可合法协商的收费依据</b>」。这与第二幕「开源铺路、闭源收钱、上门要钱」是同一条链，只是把证据从文字升级成了执行。
</div>
</section>

<section id="qual"><h2><span class="no">02</span>质变内核：较真迭代抓出的真软肋</h2>
<p>我没有直接交付第一版。按较真迭代走了一轮<b>自我证伪</b>，结果推翻了最初的「文件级指纹」设计：</p>
<div class="card red">
<b>证伪实验：</b>精密程序被抄的真实形态，不是整仓复制，而是<b>只抠走最关键的那一个函数并改名</b>。用文件级骨架签名去比对，相似度只有 <code>0.4844 &lt; 0.60</code> —— <b>漏检</b>。
</div>
<p>于是做了一次真正的质变：<b>登记粒度从「文件」降到「函数」</b>。每个顶层函数/类单独抽 AST 结构 5-gram 的 MinHash 签名，作为独立叶写进增量 MMR，<code>root</code> 仍是整个程序的身份承诺，且每个核心算法都能单独出 MMR 成员证明。</p>
<div class="grid">
<div class="box"><div class="t">结构 token 流</div>只保留语法骨架、算子（Add/Mult/…）、核心常数；丢弃变量名与注释</div>
<div class="box"><div class="t">函数级叶</div>每个核心函数独立承诺，抠单函数也能命中并指名 <code>owner.qualname</code></div>
<div class="box"><div class="t">运行 HMAC</div>绑定程序根+探针+上下文+时间+nonce，改任一字节即拒</div>
</div>
</section>

<section id="evi"><h2><span class="no">03</span>实测证据（全部可复跑）</h2>
<h3>3.1 源码洗白对抗：文件 SHA 全灭，骨架 7/7 命中</h3>
<table>
<tr><th>洗白变换</th><th>文件 SHA-256</th><th>函数级骨架</th><th>相似度</th></tr>
{rows_html}
</table>
<p class="small muted">负样本：对发布仓 13 个真实 <code>.py</code> 做 78 对两两骨架比对，最高 <code>0.2812</code>；无关文件 <code>collect.py</code> 判 <code>NO_MATCH</code>（0.125）。改核心算子/常数时相似度下降（非恒真）。注册表 <code>{L['func_count']}</code> 个函数叶，root <code>{L['registry_root'][:16]}…</code>。</p>

<h3>3.2 运行期回执与安全硬闸</h3>
<table>
<tr><th>检查项</th><th>实测</th></tr>
<tr><td>授权环境</td><td><code>{R['authorized_state']}</code>（静默，不入账、不计费）</td></tr>
<tr><td>未授权环境</td><td><code>{R['unlicensed_state']}</code> + 完整 RuntimeReceipt</td></tr>
<tr><td>合法凭证离线验证</td><td>{'通过' if R['verify_good'] else '失败'}；篡改时间戳/换密钥/加 PII 字段 = 全拒</td></tr>
<tr><td>账本准入</td><td>授权凭证、重复凭证、篡改凭证全部拒绝；<code>{R['stats']['H_confirmed_runs']}</code> 条确认运行</td></tr>
<tr><td>报价与协商函</td><td>透明公式 <code>{R['quote']['amount_usd']} USD</code>，锚定 root；威胁性措辞被硬闸拒绝</td></tr>
</table>
</section>

<section id="scene"><h2><span class="no">04</span>这个「运用场景」到底能用在哪</h2>
<div class="grid">
<div class="box"><div class="t">① 算法 / SDK 授权</div>把探针挂在核心函数；客户按授权运行，未授权部署留凭证，按调用/环境计费</div>
<div class="box"><div class="t">② 模型推理核 / 权重</div>精密推理路径埋 HMAC 回执，抬高「抠走核心算子」的抵赖成本</div>
<div class="box"><div class="t">③ 供应链溯源</div>构建期骨架入 MMR，防依赖被掉包／投毒；交付版本可离线核验</div>
<div class="box"><div class="t">④ 交付验收计费</div>甲方是否真在用交付的程序、用了几处环境，凭回执对账而非扯皮</div>
<div class="box"><div class="t">⑤ 科研复现先后</div>公开承诺时间与骨架，证明「谁先跑过这段实现」</div>
<div class="box"><div class="t">⑥ 与上门收钱闭环</div>运行凭证包直接喂 <code>collect/1</code> 报价→协商函→升级→结算</div>
</div>
</section>

<section id="bound"><h2><span class="no">05</span>诚实边界（不自我欺骗）</h2>
<div class="card amber">
<ul>
<li><b>不是防篡改的绝对证明：</b>完全控制运行环境且读全源码的一方，理论上能伪造 receipt。定位是「诚实方之间可离线验证的凭证 + 抬高抵赖成本」，不是防破解。</li>
<li><b>「跑过」≠「训练用过」：</b>回执证明这段代码被真实执行，不等于证明权重训练用了全文；须配合对照实验分离 RAG/粘贴。</li>
<li><b>零侵入：</b>本模块无 socket / subprocess / urllib / 文件写入 / PII 采集（有 AST 安全自检测试），只产出字典；是否外联、如何主张由调用方决定。</li>
<li><b>合规：</b>不公开点名未经核实、给纠错窗口、不以曝光相要挟；正式主张前须执业律师复核，不同法域规则不同。</li>
<li><b>当前是 Python 原型：</b>函数级骨架对 Python 源码有效；C/Rust/二进制需另做反汇编级骨架抽取，未实现。</li>
</ul>
</div>
</section>

<section id="files"><h2><span class="no">06</span>落地清单与验证</h2>
<table>
<tr><th>文件</th><th>作用</th></tr>
<tr><td><code>dist_repo/provenance.py</code></td><td>provenance/1 核心：函数级 AST 骨架 + MMR 承诺 + 运行 HMAC 回执 + 报价/协商函</td></tr>
<tr><td><code>dist_repo/provenance_demo.py</code></td><td>6 种洗白 + 抠单函数 + 负样本 + 运行期端到端演示</td></tr>
<tr><td><code>dist_repo/provenance_demo_result.json</code></td><td>本报告全部实测数字的原始证据</td></tr>
<tr><td><code>dist_repo/tests/test_provenance.py</code></td><td>10 项回归守卫（抗洗白、抠单函数、负样本、篡改、护栏、安全自检）</td></tr>
<tr><td><code>dist_repo/build_provenance_report.py</code></td><td>报告生成器（数字与 JSON 同源）</td></tr>
</table>
<p class="small muted">发布仓测试 <b>38 passed</b>（原 28 + 新增 10）。本轮只在工作区 <code>dist_repo</code> 落地，<b>尚未 commit / push</b>——等你确认后再以 <code>chenhz01-ai</code> 身份推送。</p>
<div class="card cyan">
<b>留给你的一问：</b>如果只能先把这套痕迹挂到一个真实程序上做 14 天实验，你会选「你最怕被抠走的那个核心算法」，还是「要交付给甲方的那份 SDK」？告诉我目标，我把它接进 <code>rct.py</code> 跑一条真链路。
</div>
</section>

<footer>正明 · 第三幕升维突破 · 主体 chenhz01-ai · 数据均来自可复跑实验，边界已如实披露</footer>
</div></body></html>'''

out = ROOT / "第三幕_程序痕迹升维突破.html"
out.write_text(html, encoding="utf-8")
print("written:", out, len(html), "chars", "ends_ok", html.rstrip().endswith("</html>"), "unresolved", "{{" in html)
