# UC 芭芭农场协议讲解


## 1. 项目概述
UC 浏览器芭芭农场（`https://farm.uc.cn`，H5 页面在 `broccoli.uc.cn`）的活动接口分两类：
- **GET 查询类**（`querySignIn`、`queryTaskList` 等）：不带安全头；
- **POST 操作类**（`triggerSignIn`、`triggerTask`、`receiveTask`、`drawCustomTaskAward`、`watering` 等）：需要
  1) 请求体 `sign`（`spam.sign`，UC native 签名）；
  2) 8 个安全头（`security.miniwua`）：`x-sign / x-sgext / x-mini-wua / x-umt / x-appkey / x-pv / x-t / x-bx-version`。

本项目把这两类本地化：
- `spam.sign` → `SgServer /sign`（unidbg 调 `libsgmainso` 的 `doCommandNative(10401)`）；
- `security.miniwua` → `SgServer /miniwua`（`doCommandNative(70102)`，即 `IUnifiedSecurityComponent.getSecurityFactors`）。

## 2. 总体架构
```
你的脚本 / 协议端
   │  POST /sign {text,salt}        → 03e9+40hex
   │  POST /miniwua {utdid,api,...} → 8 个头(已 URL 编码)
   ▼
SgServer (Java, HTTP :18099)
   │  unidbg 0.9.8 (ARM64) 模拟 libsgmainso-6.8.260602.so
   │  10101 → 10102 → 10103 → 10104 → 70101 → 70102 / 10401 / 10601
   ▼
libsgmainso（SG 主插件，AVMP/加密签名）
   ▲
   └─ JNI 桩：Context / Build / DeviceInfoCapturer / SecurityBodyAdapter / SPUtility2 / Thread 栈
```

## 3. 公共参数（query string）
POST/GET 都把设备与会话参数放在 URL query（`kps`：POST 放 body，GET 放 query 也可）：
- **账号级**：`ut`（账号 token，换号/重登变化）、`kps`（账号凭证，换号/重登即变）。
- **设备/会话级**（同一台手机同一 UC 共用）：`mt`（设备 utdid，也是 `security.miniwua` 里的 `x-umt`）、`ds / dn / sn / ni / pc / od / oc / de / lb / wf / nn` 等设备指纹。
- **客户端常量/环境**：`uc_param_str`（声明哪些参数生效）、`entry=usercenter`、`fr=android`、`pf=145`、`bi=35030`、`ve=19.3.6.1572`、`ss=392x737`、`pi=1080x2029`、`nt=2`、`nw=WIFI`、`sv=ucrelease`、`pr=UCMobile`、`mi=MI 8 UD`、`bd=xiaomi`、`os=10`、`la=zh-cn`、`bt=YZ`、`bm=APP_YPSN`、`ch=yzappstore@` 等。

## 4. 请求头
```
User-Agent: Mozilla/5.0 (Linux; U; Android 10; zh-CN; MI 8 UD Build/QKQ1.190828.002;) ... UCBrowser/19.3.6.1572 ... AliApp(UC/19.3.6.1572)
Content-Type: application/json
Origin: https://broccoli.uc.cn
Referer: https://broccoli.uc.cn/
Accept: application/json, text/plain, */*
```
POST 操作接口额外带（值均需 `encodeURIComponent`）：
`x-appkey / x-pv / x-t / x-umt / x-sign / x-sgext / x-mini-wua / x-bx-version`；
页面框架还可能带 `x-wpk-reqid / x_wpk_reqid / x-wpk-traceid / x_wpk_traceid / x-wpk-bid / x_wpk_bid`（追踪 id）。

## 5. GET 查询接口
- `GET https://farm.uc.cn/task/querySignIn?<公共参数>&appId=uc_baba_farm_task`
- `GET https://farm.uc.cn/task/queryTaskList?<公共参数>&appId=uc_baba_farm_task`
- **注意：GET 的 query 必须带 `appId=uc_baba_farm_task`**，否则服务端返回 HTTP 500。
- `querySignIn` 返回 `todayCompleted / totalCompletedDay / continuousCompletedDay / itemList` 等；`queryTaskList` 返回 `data.values[]`（`id/name/event/taskType/progress/state/...`）。

## 6. POST 接口与 `spam.sign` 签名
### 6.1 签名算法
UC H5 调 `ucapi.invoke("spam.sign", {text, salt})`，本地等价调用：
```
POST http://127.0.0.1:18099/sign
{"text": "<sign_text>", "salt": "sy5th908xb9bmgiz2ssy0cykzezkq1jf"}
→ {"ok": true, "sign": "03e9" + 40 hex}
```
native 等价：`doCommandNative(10401, [HashMap{"INPUT": text+salt}, "1001", Integer(1), "0001", FALSE])`。
- `appKey="1001"` 对应固定前缀 `03e9`（short(1001) 的十六进制）；
- `requestType=1`；`authCode="0001"`；salt 固定 `sy5th908xb9bmgiz2ssy0cykzezkq1jf`。

### 6.2 接口 / body / sign_text 对照
`appId` 固定 `uc_baba_farm_task`，`requestId` 为 UUID，`kps` 放 body。

| 接口 | body 字段 | `sign_text` 拼接顺序 |
|---|---|---|
| `/task/triggerSignIn` | `requestId, appId, kps, sign` | `kps + ut + appId + requestId` |
| `/task/triggerTask`（完成） | `requestId, appId, kps, taskId, type:"complete", sign, useUtCompleteTask, publishId?` | `kps + ut + appId + taskId + "complete" + requestId` |
| `/task/triggerTask`（领奖） | 同上，`type:"award"` | `kps + ut + appId + taskId + "award" + requestId` |
| `/task/drawCustomTaskAward` | `requestId, appId, kps, taskType, sign` | `kps + ut + appId + requestId + taskType` |
| `/pet/exchangeCash` | `requestId, appId, kps, sign`（及业务字段） | `kps + ut + appId + requestId` |
| `/watering` | `requestId, appId, kps, waterTimes`（**无 sign 字段**） | 无 |

`taskType` 示例：`TOMORROW_GIFT`、`MULTI_OPEN_GIFT`、`NEW_USER_GIFT`。

## 7. `security.miniwua` 安全头协议
### 7.1 H5 → Java → native 调用链
1. H5（`index.fb7ea9.js`）：仅 4 个 POST 接口加头（`triggerSignIn/triggerTask/receiveTask/drawCustomTaskAward`）；
   `text = miniwuaText(query) || store.user.utdId || uId || ut`，`api = 接口 path`；
   `c.lg({text, api})` → `window.ucapi.invoke("security.miniwua", ...)`，返回值做 `encodeURIComponent`。
2. 原生 `com.uc.browser.jsinject.handler.v4.execute`：
   `cg1.f.b().d(text, api)` → 组装返回：
   - `output` = `cg1.f.d` 的 HashMap（`x-sign, x-sgext, x-mini-wua, x-umt`）
   - `appkey = "21711551"`
   - `x-pv = "6.3"`
   - `x-t = System.currentTimeMillis() / 1000`（秒级）
   - `x-bx-version` 为空串
3. `cg1.f.d`：`getSecurityFactors({data:text, env:0, appkey:"21711551", api, useWua:false})`
   → `C0058.m188`：
   ```
   doCommand(70103, [bizId=0])
   doCommand(70102, [appkey, data, useWua, env, api,
                     extendParas, authCode, signKey, miniWua, requestId, bizId, flag])
   ```
   → 返回 `{x-sign, x-sgext, x-mini-wua, x-umt}`。

### 7.2 8 个头说明
| 头 | 来源/算法 | 输入绑定 | 能否纯算法计算 |
|---|---|---|---|
| `x-appkey` | 常量 `21711551` | — | 是 |
| `x-pv` | 常量 `"6.3"` | — | 是 |
| `x-t` | `System.currentTimeMillis()/1000` 秒级 | 时间 | 是 |
| `x-bx-version` | 空串 | — | 是 |
| `x-umt` | 70102 返回的设备 utdid（`DeviceInfoCapturer(135)` = `UTDevice.getUtdid`），等于 URL 的 `mt` | mt | 取值可直接用 mt（URL 编码） |
| `x-sign` | 70102 native 生成；URL 解码后 base64 固定 76 字节，前 9 字节 `6b35884d2d34e31000` | appkey + data(text) + api + env + useWua + 时间 + 设备态 | 否（需跑 so） |
| `x-sgext` | 70102 native 生成；URL 解码后 `JB` 开头的 base64（解码跳过 2 字符） | 同上 + SG 设备/环境扩展数据 | 否（需跑 so） |
| `x-mini-wua` | 70102 native 生成；URL 解码后 base64 | 同上 | 否（需跑 so） |

### 7.3 本地生成服务 `POST /miniwua`
```
POST http://127.0.0.1:18099/miniwua
{"utdid":"<MT>","text":"<H5 utdId, 缺省=utdid>","api":"/task/triggerSignIn"}
→ {"ok":true,
   "headers": {8 个头，x-sign/x-sgext/x-mini-wua/x-umt 已 encodeURIComponent},
   "raw":     {同上，未编码}}
```
- 不传 `time` 时服务端按当前整秒冻结模拟时钟，保证 `x-t` 与 token 内时间一致；传 `time`（秒）仅用于复现测试。
- `utdid` 必须传 `mt`；`text` 缺省=utdid，H5 实际值为 `miniwuaText || user.utdId`。
- 单次调用约 0.17s（预热后），首次调用约 7~9s；服务启动约 15~25s。

## 8. 业务接口速览
| 用途 | 方法 | 说明 |
|---|---|---|
| 签到状态 | GET `/task/querySignIn` | 需 `appId` |
| 任务列表 | GET `/task/queryTaskList` | 需 `appId` |
| 每日签到 | POST `/task/triggerSignIn` | `sign_text` 见 6.2 |
| 完成任务 | POST `/task/triggerTask` `type=complete` | 外跳类任务不校验真实跳转 |
| 领取奖励 | POST `/task/triggerTask` `type=award` | `state=1` 时调用 |
| 固定礼包 | POST `/task/drawCustomTaskAward` | `taskType=TOMORROW_GIFT/MULTI_OPEN_GIFT/NEW_USER_GIFT` |
| 收任务奖励 | POST `/task/receiveTask` | 同属需安全头的 4 接口之一 |
| 浇水 | POST `/watering` `{waterTimes:1}` | 无 `sign`；有每日上限 |
| 松子回收 | POST `/pet/exchangeCash` | 周末 `whetherWeekendExchange=true` 时 |

## 9. 部署与复现步骤（使用者自备依赖）
1. 准备 **JDK 21** 与 **unidbg 0.9.8** 依赖 jar。
2. 准备自己的 UC 安卓版 APK（19.3.6.1572），用 `scripts/prepare_apk.py` 提取 `libsgmainso-6.8.260602.so` 与 APK 副本到 `sg_local/lib/`、`sg_local/assets/uc_plus_sg.apk`、`sg_local/android_root/data/app/com.UCMobile-1/base.apk`。
3. 编译并启动：
   ```bash
   javac -encoding UTF-8 -cp "classes:unidbg_lib/*" -d classes sg_local/SgServer.java
   java -Dfile.encoding=UTF-8 -cp "classes:unidbg_lib/*" SgServer   # :18099
   ```
4. 调用示例：
   ```bash
   python python/gen_headers.py --utdid "<MT>" --api /task/triggerSignIn
   ```
