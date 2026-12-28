# UC 芭芭农场协议工具

> UC Farm Protocol Tools —— 本地签名（spam.sign）与安全头（security.miniwua）生成，协议讲解见 `docs/PROTOCOL.md`。

本地复现 UC 浏览器芭芭农场（`farm.uc.cn`）协议工具：
- **spam.sign**：本地 HTTP 签名服务（unidbg 模拟 `libsgmainso-6.8.260602.so`，`doCommandNative(10401)`），与真机输出一致；
- **security.miniwua**：本地生成 POST 接口所需的 8 个安全头（`x-sign / x-sgext / x-mini-wua / x-umt / x-appkey / x-pv / x-t / x-bx-version`，`doCommandNative(70102)`）；
- **协议文档**：GET/POST 接口、公共参数、签名规则、安全头调用链。

完整协议讲解见 **[docs/PROTOCOL.md](docs/PROTOCOL.md)**。

## 目录结构
```
README.md
docs/PROTOCOL.md             # 协议讲解（参数/接口/签名/安全头/部署）
sg_local/SgServer.java       # unidbg 本地服务：/sign /kps /sgenc /decrypt /sgdec /miniwua
sg_local/start_server.bat    # Windows 启动脚本
sg_local/start_server.sh     # Linux/macOS 启动脚本
python/gen_headers.py        # miniwua 8 头生成客户端（CLI + import）
python/sign_client.py        # spam.sign / kps 客户端
python/example_request.py    # triggerSignIn 请求示例（占位符）
scripts/prepare_apk.py       # 从你自备的 UC APK 提取运行所需文件
```

## 快速开始
1. 准备 JDK 21、unidbg 0.9.8 依赖 jar（放到 `unidbg_lib/` 或用 `SG_CP` 指定 classpath）。
2. 准备自己的 UC 安卓 APK（19.3.6.1572）：
   ```bash
   python scripts/prepare_apk.py /path/to/uc_base.apk
   ```
   会提取 `libsgmainso-*.so` 到 `sg_local/lib/`，并复制 APK 到 `sg_local/assets/uc_plus_sg.apk` 与 `sg_local/android_root/data/app/com.UCMobile-1/base.apk`。
3. 编译并启动服务（默认端口 18099）：
   ```bash
   cd sg_local
   javac -encoding UTF-8 -cp "classes;../unidbg_lib/*" -d classes SgServer.java
   start_server.bat          # 或 java -Dfile.encoding=UTF-8 -cp "classes;../unidbg_lib/*" SgServer
   ```
4. 生成签名 / 安全头：
   ```bash
   python python/sign_client.py --text "kps+ut+uc_baba_farm_task+requestId"
   python python/gen_headers.py --utdid "<MT>" --api /task/triggerSignIn
   ```

## 服务接口
| 接口 | 请求 | 说明 |
|---|---|---|
| `POST /sign` | `{"text": "...", "salt": "..."}`（不传 salt 用默认 salt） | `spam.sign`，返回 `03e9` + 40hex |
| `POST /miniwua` | `{"utdid":"<mt>","api":"/task/...", "text":"...", "time":秒?}` | `security.miniwua` 8 个头（headers 已 URL 编码，raw 未编码） |
| `POST /kps` | `{"token":"...","uid":"...","nickname":"..."}` | 构造 `kps` |
| `POST /sgenc` / `/sgdec` / `/decrypt` | 见源码 | SG 10601 加解密调试 |
| `GET /status` | — | 存活检查 |

## 注意
- 账号凭证（`ut`、`kps`）需来自真实登录，本仓库不包含任何账号参数或真机数据；
- 运行所需的 UC APK / `libsgmainso` 请自行准备，本仓库不分发第三方二进制与反编译产物（见 `NOTICE`）。
