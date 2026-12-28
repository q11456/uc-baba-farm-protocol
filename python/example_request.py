#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
使用占位符的 POST /task/triggerSignIn 示例。
运行前：启动 SgServer；把 <UT>/<KPS>/<MT>/<UTDID> 换成你自己的值。
"""
import json, sys, time, uuid, os
import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_headers import gen_headers
from sign_client import spam_sign

def main():
    ut = "<UT>"
    kps = "<KPS>"
    mt = "<MT>"
    utdid_text = "<UTDID>"          # H5 user.utdId；可缺省为 mt
    base = "https://farm.uc.cn"
    params = {
        "entry": "usercenter",
        "uc_param_str": "dsdnfrpfbivessbtbmnilauputogpintnwmtsvcppcprsnnnchmicgodmekplobdmicgodcadebcaaoclbwfos",
        "fr": "android", "pf": "145", "bi": "35030", "ve": "19.3.6.1572",
        "la": "zh-cn", "pr": "UCMobile", "sv": "ucrelease", "mi": "MI 8 UD",
        "bd": "xiaomi", "os": "10", "nt": "2", "nw": "WIFI", "mt": mt,
        "ut": ut, "appId": "uc_baba_farm_task",
        # 其余设备指纹参数 ds/dn/sn/ni/pc/od/oc/de/lb/wf/nn 按抓包补齐
    }
    rid = str(uuid.uuid4())
    app_id = "uc_baba_farm_task"
    sign = spam_sign(kps + ut + app_id + rid)                  # sign_text 规则见 docs/PROTOCOL.md
    headers = gen_headers(utdid=mt, api="/task/triggerSignIn", text=utdid_text)["headers"]
    body = {"requestId": rid, "appId": app_id, "kps": kps, "sign": sign}
    r = requests.post(base + "/task/triggerSignIn", params=params, json=body, headers={
        **headers,
        "User-Agent": "Mozilla/5.0 (Linux; U; Android 10; zh-CN; MI 8 UD Build/QKQ1.190828.002;) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/100.0.4896.58 UCBrowser/19.3.6.1572 Mobile Safari/537.36 AliApp(UC/19.3.6.1572)",
        "Origin": "https://broccoli.uc.cn",
        "Referer": "https://broccoli.uc.cn/",
    }, timeout=30)
    print(r.status_code, r.text[:500])

if __name__ == "__main__":
    main()
