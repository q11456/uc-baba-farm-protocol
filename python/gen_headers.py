#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UC security.miniwua 安全头本地生成器（HTTP 客户端）

依赖本地已启动的 SgServer（uc_farm/sg_local/start_sign_server.bat，默认 127.0.0.1:18099），
该服务用 unidbg 模拟 libsgmainso-6.8.260602.so，执行 doCommandNative(70102) =
IUnifiedSecurityComponent.getSecurityFactors（等价 cg1.f.d(text, api)）。

用法:
  python gen_headers.py --utdid "<MT>" --api /task/triggerSignIn
  python gen_headers.py --utdid "<MT>" --api /task/triggerTask --text "<UTDID_OR_TEXT>"
  python gen_headers.py --utdid "<MT>" --api ... --time 1798048490     # 固定秒级时间（复现/调试）

返回 JSON:
  headers: 8 个头的最终发送值（x-sign/x-sgext/x-mini-wua/x-umt 已做 encodeURIComponent）
  raw:     未 URL 编码的原始值
"""
import argparse, json, sys, urllib.request, urllib.error

DEFAULT_URL = "http://127.0.0.1:18099"
HEADER_KEYS = ["x-sign", "x-sgext", "x-mini-wua", "x-umt", "x-appkey", "x-pv", "x-t", "x-bx-version"]


def gen_headers(utdid: str, api: str, text: str = None, time: int = None,
                url: str = DEFAULT_URL, timeout: int = 120) -> dict:
    """生成 8 个安全头。返回 {"headers": {...}, "raw": {...}}。
    utdid: 设备 utdid（即请求 URL 里的 mt 参数，UTDevice.getUtdid 的值）
    api:   接口 path，如 /task/triggerSignIn、/task/triggerTask、/task/drawCustomTaskAward
    text:  cg1.f.d 的 data（H5 的 miniwuaText || user.utdId）；缺省=utdid
    time:  秒级时间戳；缺省用服务器当前时间（并保证 x-t 与 token 内时间一致）
    """
    payload = {"utdid": utdid, "api": api}
    if text is not None:
        payload["text"] = text
    if time is not None:
        payload["time"] = int(time)
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url.rstrip("/") + "/miniwua", data=data,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise RuntimeError("无法连接 SgServer %s: %s（先运行 uc_farm/sg_local/start_sign_server.bat）" % (url, e))
    if not d.get("ok"):
        raise RuntimeError("SgServer 返回失败: %r" % (d,))
    return {"headers": d["headers"], "raw": d["raw"]}


def main():
    ap = argparse.ArgumentParser(description="生成 UC security.miniwua 的 8 个安全头")
    ap.add_argument("--utdid", required=True, help="设备 utdid（= URL mt 参数；x-umt 会用这个值）")
    ap.add_argument("--api", required=True, help="接口 path，如 /task/triggerSignIn")
    ap.add_argument("--text", default=None, help="传给 70102 的 data（默认=utdid）")
    ap.add_argument("--time", type=int, default=None, help="固定秒级时间戳（调试/复现用，默认当前时间）")
    ap.add_argument("--url", default=DEFAULT_URL, help="SgServer 地址，默认 %s" % DEFAULT_URL)
    ap.add_argument("--raw", action="store_true", help="同时输出 raw 原始值")
    args = ap.parse_args()
    r = gen_headers(args.utdid, args.api, text=args.text, time=args.time, url=args.url)
    out = r["headers"] if not args.raw else r
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
