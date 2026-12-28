#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""spam.sign / kps 本地客户端。依赖已启动的 SgServer（默认 http://127.0.0.1:18099）。"""
import argparse, json, urllib.request, urllib.error

DEFAULT_URL = "http://127.0.0.1:18099"
DEFAULT_SALT = "sy5th908xb9bmgiz2ssy0cykzezkq1jf"

def _post(url, payload, timeout=60):
    req = urllib.request.Request(url.rstrip("/") + "/sign",
                                 data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8"))
    if not d.get("ok"):
        raise RuntimeError(d)
    return d

def spam_sign(text: str, salt: str = DEFAULT_SALT, url: str = DEFAULT_URL) -> str:
    """返回 '03e9' + 40hex 的 sign 字符串。"""
    return _post(url, {"text": text, "salt": salt})["sign"]

def build_kps(token: str, uid: str, nickname: str = "", url: str = DEFAULT_URL) -> str:
    req = urllib.request.Request(url.rstrip("/") + "/kps",
                                 data=json.dumps({"token": token, "uid": uid, "nickname": nickname},
                                                 ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read().decode("utf-8"))
    if not d.get("ok"):
        raise RuntimeError(d)
    return d["kps"]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--text", required=True)
    ap.add_argument("--salt", default=DEFAULT_SALT)
    ap.add_argument("--url", default=DEFAULT_URL)
    a = ap.parse_args()
    print(json.dumps({"sign": spam_sign(a.text, a.salt, a.url)}, ensure_ascii=False))
