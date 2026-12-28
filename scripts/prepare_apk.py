#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从你自备的 UC 安卓 APK 中提取运行 SgServer 所需的文件（本仓库不附带 APK/so）。

用法:
  python scripts/prepare_apk.py /path/to/uc_base.apk
提取内容:
  sg_local/lib/libsgmainso-<version>.so       （APK 内 lib/arm64-v8a/libsgmainso-*.so）
  sg_local/assets/uc_plus_sg.apk              （APK 副本）
  sg_local/android_root/data/app/com.UCMobile-1/base.apk （APK 副本）
"""
import os, shutil, sys, zipfile

def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    apk = os.path.abspath(sys.argv[1])
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sg = os.path.join(root, "sg_local")
    os.makedirs(os.path.join(sg, "lib"), exist_ok=True)
    os.makedirs(os.path.join(sg, "assets"), exist_ok=True)
    dst_base = os.path.join(sg, "android_root", "data", "app", "com.UCMobile-1")
    os.makedirs(dst_base, exist_ok=True)
    n = 0
    with zipfile.ZipFile(apk) as z:
        for name in z.namelist():
            if name.startswith("lib/arm64-v8a/libsgmainso-") and name.endswith(".so"):
                out = os.path.join(sg, "lib", os.path.basename(name))
                with z.open(name) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                print("extracted", out); n += 1
    if n == 0:
        print("WARN: 未在 APK 中找到 lib/arm64-v8a/libsgmainso-*.so，请确认是 UC 安卓版 APK")
    shutil.copyfile(apk, os.path.join(sg, "assets", "uc_plus_sg.apk"))
    shutil.copyfile(apk, os.path.join(dst_base, "base.apk"))
    print("copied APK -> sg_local/assets/uc_plus_sg.apk")
    print("copied APK -> sg_local/android_root/data/app/com.UCMobile-1/base.apk")

if __name__ == "__main__":
    main()
