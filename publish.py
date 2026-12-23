#!/usr/bin/env python3
"""一键发布：验证 token 归属 -> 建仓 -> 推送 -> 回读校验。

用法（token 只在内存里，不落盘、不回显）：
    GH_PUSH_TOKEN=<fine-grained-token> python publish.py

安全纪律：
- 只接受属于 chenhz01-ai 的 token，身份不符立即中止
- 任何输出都不打印 token 本体，只打印 login
- 推送走已验证的 SSH key（core.sshCommand），不走 token
"""
import os
import sys
import json
import urllib.request
import urllib.error
import subprocess

REPO = "chenhz01-ai/receipts-plus"
NAME = "receipts-plus"
EXPECT_LOGIN = "chenhz01-ai"
UA = "zhengming-audit/1.0"


def die(msg):
    print("[ABORT]", msg)
    sys.exit(1)


def api(method, path, token=None, body=None):
    url = "https://api.github.com" + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


def main():
    tok = os.environ.get("GH_PUSH_TOKEN", "").strip()
    if not tok:
        die("环境变量 GH_PUSH_TOKEN 为空。请先设置 chenhz01-ai 的 fine-grained token（repo 权限）。")

    # 1. 验证 token 归属 —— 绝不接受旧号或身份不符的 token
    code, user = api("GET", "/user", tok)
    login = user.get("login", "")
    if code != 200 or login != EXPECT_LOGIN:
        die(f"token 身份不符：期望 {EXPECT_LOGIN}，实际 login={login or user.get('message', '未知')}（HTTP {code}）。")
    print(f"[1/4] token 归属确认：{login} ✓")

    # 2. fine-grained token 权限探测 + 建仓（已存在则跳过）
    code, repo = api("GET", f"/repos/{REPO}", tok)
    if code == 200:
        print(f"[2/4] 仓库已存在，跳过建仓（html_url={repo.get('html_url')}）")
    elif code == 404:
        body = {
            "name": NAME,
            "description": "Erasure-as-evidence gate + recursive interrogation toolkit. Stars are free, receipts are not.",
            "private": False,
            "has_issues": True,
            "has_wiki": False,
        }
        code, repo = api("POST", "/user/repos", tok, body)
        if code not in (200, 201):
            die(f"建仓失败 HTTP {code}: {repo.get('message')}（fine-grained token 需勾选 Contents=read/write 与 Administration 或 repo 权限）。")
        print(f"[2/4] 建仓成功：{repo.get('html_url')} ✓")
    else:
        die(f"探测仓库状态失败 HTTP {code}: {repo.get('message')}")

    # 3. SSH 推送（走已验证的 SSH key，不用 token）
    remote = "git@github.com:" + REPO + ".git"
    subprocess.run(["git", "remote", "remove", "origin"], capture_output=True)
    r = subprocess.run(["git", "remote", "add", "origin", remote], capture_output=True, text=True)
    if r.returncode != 0:
        die("设置 remote 失败：" + r.stderr.strip())
    r = subprocess.run(["git", "push", "-u", "origin", "HEAD:main"], capture_output=True, text=True)
    if r.returncode != 0:
        die("push 失败：" + (r.stderr or r.stdout).strip()[-600:])
    print("[3/4] SSH 推送成功 ✓")

    # 4. 回读校验：确认远端 main 的文件清单与本地一致
    import time
    time.sleep(2)
    code, tree = api("GET", f"/repos/{REPO}/git/trees/main?recursive=1", tok)
    if code == 200:
        remote_files = sorted(x["path"] for x in tree.get("tree", []) if x["type"] == "blob")
        local_files = sorted(subprocess.run(["git", "ls-files"], capture_output=True, text=True).stdout.split())
        missing = [f for f in local_files if f not in remote_files]
        if missing:
            die("回读校验失败，远端缺少文件：" + ", ".join(missing))
        print(f"[4/4] 回读校验通过：远端 {len(remote_files)} 个文件与本地一致 ✓")
    else:
        print(f"[4/4] 回读校验跳过（树接口 HTTP {code}，但 push 已成功）")

    print("\nDONE:", f"https://github.com/{REPO}")


if __name__ == "__main__":
    main()
