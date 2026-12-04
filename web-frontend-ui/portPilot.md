# Port Pilot — 面向 AI Agent 的串口/TCP/UDP 硬件调试器（实为 SerialBot 的镜像快照）

> 学习笔记 · 调研时间 2026-12-04
> 用户给的地址: https://github.com/agentthink/port-pilot
> **上游真身**: https://github.com/jerry-token/serialbot （SerialBot，GPL-3.0-only）
> 官网: https://serialbot.aiany.cc （单一落地页，无独立文档站；`/zh/` 是中文版）
> 语言: Rust 14.3 MB · ⭐ 27（镜像）/ 25（上游）· 快照 2026-11-20 · 上游 v0.3.0-beta.12（2026-12-03）

---

## 📌 Abstract（摘要）

**核心命题**：⭐ 用户给的这个地址**不是项目本体，而是一个第三方账号在 2026-11-22 建的"再发布快照"** —— 快照内容与上游 SerialBot 的某个 commit **逐字节相同（tree hash 完全一致）**，但仓库描述被改写、且**上游随后 11 天里 85 个 commit 的全部改进都不在这个快照里**。

**方法论骨架**：

| 环节 | 怎么验的 | 结论 |
|---|---|---|
| 是不是 fork？ | `gh api --jq '.fork, .parent.full_name'` | **`fork: false`** —— 不是 GitHub fork，所以没有 upstream 关联标记 |
| 是不是同一份代码？ | 比对 `git rev-parse HEAD^{tree}` | ⭐ **两边 tree hash 都是 `e0beb757188bc2481cac8c61f15b57e25fa8afd5`**；`diff -rq` 结果 **0 个差异文件** |
| 对应上游哪个 commit？ | 在上游 `git log --all --format='%H %T'` 里找同 tree | **`222d543`（2026-11-20 19:01 CST）** —— 精确对上，不是"大概某个版本" |
| 落后多少？ | `git rev-list --count 222d543..HEAD` | 上游领先 **85 个 commit**，2026-11-20 → 2026-12-03 |
| 镜像作者自己怎么说？ | 读该仓 issue #1 | ⭐ 上游作者 Jerry Token 在镜像仓开了 issue：「本仓是 jerry-token/serialbot 的未修改副本，请去上游，并遵守 GPL-3.0 第 5 条加修改声明」 |

⭐ **最该带走的一条**：**镜像快照会冻结已修的安全漏洞**。该快照的 `Cargo.lock` 里 `url 2.5.8`（上游已于 commit `1653fd5` 升到 2.5.9 修 RUSTSEC-2026-0592）、`cookie 0.18.2`（上游已是 0.18.3 修 RUSTSEC-2026-0594）。**照着镜像仓的 lock 文件构建，cargo-deny 会直接报 2 个漏洞** —— 这不是镜像作者的问题，是"冻结快照"这个模式的固有代价。

⭐ **第二条**：该镜像账号 `agentthink` 有 **136 个公开仓、99 个标 `fork: false`**，逐个抽查（`gx-trace`←`purinzan/gx3-cli-mcp`、`tia-portal-mcp`←`Czarnak/tia-portal-mcp`、`three-screen-lab`←`yinweinidongle/screen-picture-demo`）**上游 tree hash 全部能对上**。这是一个**批量镜像农场**，不是个人项目空间 —— 意味着你在 GitHub 搜到某个"看起来很新"的工业上位机/AI 工具仓库时，**第一件该做的事是查它是不是某个更早原创仓库的快照**。

⭐ **第三条**：上游 SerialBot 本身的定位很对我们胃口 —— **它是给 AI Agent 用的"硬件验证闭环"**：agent 通过 MCP 直接开串口、发命令、等回复、看波形，**但每一次改动都要用户在弹窗里点头**（`Guard` trait + `Action` 审批流），且 MCP 服务默认关闭、只监听 127.0.0.1、必须带 bearer token、Host 白名单默认只含 loopback（防 DNS rebinding）、带 `Origin` 的请求默认全拒（防浏览器页调用）。

---

## 一、一句话定位

**上游 SerialBot**：一款 Rust + Tauri 写的跨平台串口调试助手，内置 MCP 服务，让 AI Agent 能在真实开发板（ESP32/STM32/Zephyr…）上自己烧录、看日志、验证固件行为 —— **人的角色从"人肉传话"退化成"逐次点确认"**。

**本次调研对象 port-pilot**：上述项目的**未修改再发布快照**（见 §二）。

---

## 二、事实核查：port-pilot 到底是什么

### 2.1 逐条实测

| 检验项 | 命令 | 结果 |
|---|---|---|
| 是否 GitHub fork | `gh api repos/agentthink/port-pilot --jq '.fork, .parent.full_name'` | **`false` / `null`** —— 不是 fork，GitHub 不显示 "forked from" |
| 是否上游关联 | `.source.full_name` | `null` |
| 单 commit 历史 | `gh api repos/agentthink/port-pilot/commits` | **只有 1 个 commit**：`ceb63db`（2026-11-22 13:10 CST），作者 **"Your Name <you@example.com>"**，message = `init` |
| 代码是否同一份 | `git rev-parse HEAD^{tree}`（两边） | **完全相同**：`e0beb757188bc2481cac8c61f15b57e25fa8afd5` |
| 内容是否逐字节相同 | `diff -rq /tmp/sb(上游@222d543) /tmp/pp --exclude=.git` | **0 个差异文件** |
| 对应上游 commit | 上游 `git log --all --format='%H %T'` 找同 tree | **`222d54385ace0097a8408f814a4bfe2a14f0652a`（2026-11-20）** |
| 上游领先多少 | `git rev-list --count 222d543..HEAD` | **85 个 commit**（上游 `pushed_at` 2026-12-03） |
| 贡献者 | `gh api .../contributors` | **返回空** —— 因为是单 commit 单作者 |
| 仓库描述 | `.description` | ⭐ **被改写过**（见 §2.3） |
| topics | `.topics` | **空**（上游有 18 个：ai-agent / mcp / esp32 / stm32 / zephyr / tauri …） |
| Releases | `gh api .../releases` | **0 个**（上游 12 个 beta release，从 v0.3.0-beta.1 到 beta.12） |
| Pages | `gh api .../pages` | **404 Not Found**（未启用）；上游 `serialbot.aiany.cc` 状态 `built` |
| Pages workflow 结果 | run `44988284106` | **Deploy 失败** —— `Run actions/deploy-pages@v5` 挂（未启用 Pages） |
| CI 最近一次 | run `46429341280`（2026-11-30） | **失败**，但只有 1 个 job 挂：`Licenses & advisories`（详见 §2.4） |
| 其他 CI job | 同 run | Test(win/mac/ubuntu×2) / Clippy×4 / Format / Docs / Frontend / Bundle / **Coverage ≥85%** / MSRV 1.90 —— **全部 success** |

### 2.2 镜像作者自己留了声明 ⭐

镜像仓的 **issue #1（open，作者 jerry-token 本人）**：

> Hi! Thanks for your interest in SerialBot (https://github.com/jerry-token/serialbot).
> Just a quick note for visitors: this repository (port-pilot) is an **unmodified copy** of the original serialbot repository.
> For the latest updates, official releases, and issue tracking, please visit the upstream repository…
> Also, if you plan to modify this codebase under port-pilot, please remember to comply with **GPL-3.0 Section 5** by adding prominent modification notices.

⭐ **注意 README 里仍然是上游链接**：CI badge、Release badge、站点 CTA 按钮、下载表全部指向 `jerry-token/serialbot`；`site/CNAME` 内容仍是 `serialbot.aiany.cc`。**镜像作者连 README 里的链接都没改** —— 这反而是最硬的证据。

### 2.3 被改写的地方（也说明了镜像作者的意图）

| 位置 | 上游 | 镜像 |
|---|---|---|
| 仓库描述 | "⚡ AI serial port assistant with a built-in MCP server: let AI agents read UART logs and debug ESP32/STM32 boards…" | "一款面向 AI Agent 的跨平台硬件通信与调试工具，支持串口、TCP/UDP 多协议连接，并内置 MCP 服务…" |
| topics | 18 个（ai-agent / mcp / esp32 / rust / tauri…） | **空** |
| README / CLAUDE.md / Cargo.toml / 源码 | — | **完全未改**（含 `repository = "https://github.com/jerry-token/serialbot"`） |

⭐ 描述里新增了 **"TCP/UDP 多协议"** 这个卖点 —— 这个说法本身**不算造假**（上游确实有 `transport/net.rs`，932 行，支持 TCP 客户端 / TCP 服务端 / UDP），但上游自己没这么宣传。

### 2.4 ⭐ 镜像快照冻结了两个已修漏洞

镜像的 CI `Licenses & advisories` job 挂了，日志实跑抓到的两条：

```
error[vulnerability]: Stack overflow in `Url::origin()` on nested `blob:` URLs
    ├─ Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0592
error[vulnerability]: Private cookie nonces can repeat in processes that fork
    ├─ Advisory: https://rustsec.org/advisories/RUSTSEC-2026-0594
advisories FAILED, bans ok, licenses ok, sources ok
```

**根因**（实测 `Cargo.lock` 版本对比）：

| 依赖 | 镜像快照（2026-11-20） | 上游当前（2026-12-03） | 上游修复 commit |
|---|---|---|---|
| `url` | **2.5.8**（受影响，≤2.5.8） | 2.5.9 ✅ | `1653fd5 fix(deps): update url to 2.5.9 (RUSTSEC-2026-0592) (#81)` |
| `cookie` | **0.18.2**（受影响，≥0.14.0 <0.18.3） | 0.18.3 ✅ | 已升级（≥0.18.3 修复） |

两条 advisory 的实际影响：

- **RUSTSEC-2026-0592**（url）：`Url::origin()` 处理 `blob:` URL 时把 path 当 URL 再递归调自己，**每层 `blob:` 前缀吃一层栈帧且无嵌套深度上限** → 栈溢出 DoS。触发需要构造深层嵌套 blob URL。
- **RUSTSEC-2026-0594**（cookie）：**fork 出来的进程会复用私有 cookie nonce**（`PrivateJar::add` / `add_original`），影响 ≥0.11.3 <0.12.0 与 ≥0.14.0 <0.18.3。CVSS 6.5 MEDIUM，`CVE-2026-140014`。**对串口工具来说影响有限**（cookie crate 在这里是 HTTP 客户端侧依赖，不是 MCP 服务端的鉴权机制 —— MCP 用的是自己实现的 bearer token）。

⭐ **对照事实**：上游同一 job 现在是 **success**（run `47090771000`，2026-12-03，16 个 job 全绿）。**镜像因为停在 11-20，恰好把漏洞修好之前的依赖树冻住了。**

---

## 三、⭐ 更值得记的发现：agentthink 是镜像农场

用户给的这个仓不是孤例。`agentthink` 账号（2026-01-08 注册，240 followers）有 **136 个公开仓**，其中 **99 个标 `fork: false`** —— 意味着它们是**用 git clone + push 造出来的镜像**（GitHub fork 会被标 `fork: true`）。

逐个抽查，**上游 tree hash 全部能对上**：

| 镜像仓 | ★ | 镜像 commit 数 | 对应上游 | 上游 tree 命中 |
|---|---|---|---|---|
| `agentthink/port-pilot` | 27 | 1（`init`） | `jerry-token/serialbot` @ `222d543` | ✅ 完全一致，`diff -rq` **0 差异** |
| `agentthink/gx-trace` | 3 | 1（`init`） | `purinzan/gx3-cli-mcp` | ✅ 上游有 **2** 个 commit 同 tree |
| `agentthink/tia-portal-mcp` | 9 | 1（`init`） | `Czarnak/tia-portal-mcp` | ✅ 上游有 **1** 个 commit 同 tree |
| `agentthink/three-screen-lab` | 39 | 1（`init`） | `yinweinidongle/screen-picture-demo` | ✅ README 内 CI badge / clone 命令仍指向上游 |

⭐ **本仓已有笔记正好撞上这个模式**：`web-frontend-ui/three-screen-lab.md` 的开头写着「**上游出处：`github.com/agentthink/three-screen-lab`（实为 `yinweinidongle/screen-picture-demo` 的再发布快照）**」—— 同一个账号、同一种手法，我们上次已经踩到过一次。

**镜像仓的星数普遍高于原仓**（port-pilot 27★ vs 上游 25★；three-screen-lab 39★ vs 上游 18★）—— 原因是镜像仓名更"通用"、描述更 SEO 友好（"工业上位机""AI 数字孪生""Modbus"这些词更容易被搜到）。

⭐ **给读者的可复用判据**（四步，2 分钟内出结论）：

```bash
# 1) 是不是 GitHub fork？（不是 → 手工 clone 出来的镜像嫌疑大）
gh api repos/<owner>/<repo> --jq '{fork:.fork, parent:.parent.full_name, desc:.description, topics:.topics}'

# 2) 是不是单 commit？
gh api repos/<owner>/<repo>/commits --jq 'length'   # 1 = 快照

# 3) 提交信息里有没有别的项目名？（镜像作者往往只改描述，不改内容）
gh api repos/<owner>/<repo>/readme --jq '.content' | base64 -d \
  | grep -oE 'github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' | sort -u

# 4) 树哈希对拍（决定性证据）
git clone --depth 1 https://github.com/<owner>/<repo> /tmp/m && cd /tmp/m && git rev-parse HEAD^{tree}
#   → 去上游 git log --all --format='%H %T' 里 grep 这个 tree
```

---

## 四、上游 SerialBot 本身：架构与设计

> 以下全部基于**上游当前代码**（`/tmp/sb`，HEAD `d029ff7`，2026-12-03，165 commits），因为镜像快照落后 85 个 commit。

### 4.1 定位：给 Agent 补上"硬件验证闭环"

上游 README 的核心论证是：编码 Agent 靠自己验证结果赢得信任（引 Lauren Tan @poteto 的做法），但**固件开发一直缺这个闭环** —— 代码跑得对不对，答案在板子上，板子只通过串口说话。于是中间总得有个人：烧录、盯日志、复制关键行给 AI、再解释发生了什么。

SerialBot 补的就是这一环：**AI 能写代码，却看不到代码在板子上跑成了什么样**。

⭐ **最关键的设计立场**（README 原话）：**「SerialBot 只负责传数据，知识由你的 Skill 提供。」** —— 它只做"在设备和大模型之间转发原始数据，带时间戳、标记和等待能力"，**不多做一件事**。要执行哪些步骤、按什么顺序、某行日志意味着什么（数据手册、启动流程、错误码、团队约定），**全部属于用户仓里的 Skill（Claude Code Skill / `CLAUDE.md`）**。

> 这一条对我们尤其重要 —— **它明确拒绝把领域知识内置**，工具保持"薄"。跟 Hermes 的 skill 哲学一致。

### 4.2 一个内核，三种用法

| 入口 | 载体 | 说明 |
|---|---|---|
| 桌面应用 | `app/`（Tauri 2 + React） | 多串口分标签、日志、波形图、帧解析、测试序列 |
| 命令行 | `crates/serialbot-cli` | `serialbot-cli` 子命令：`ports` / `send` / `monitor` / `run` / `signal` / `open` / `tui` / `mcp`（含 `mcp config cursor`） |
| MCP 服务 | `crates/serialbot-mcp` | Streamable HTTP，`/mcp`，默认端口 **9633** |

三边共用 `serialbot-core`，因此**在一处写的测试脚本 / 命令组 / 协议文件，另两处直接可用**。

### 4.3 ⭐ MCP 工具集（实测 `tools.rs` 提取，17 个）

```
port.list          session.list        session.open
io.write           io.read             io.wait_for
io.send_and_expect io.signals          io.break
log.mark           log.query
session.close      session.release     session.reopen
session.configure  session.rename      session.auto_reconnect
command.list       command.call
```

设计原则（README + `CLAUDE.md`）：**MCP 工具是一小撮精选的**；其余一切走 `command.list` / `command.call`。

### 4.4 ⭐ 安全设计：这是整个项目最值得抄的部分

**（a）Guard —— 人在回路**

`crates/serialbot-mcp/src/guard.rs` 定义 `Guard` trait：agent 任何**写操作**（发数据、改线路、改配置、开关端口）先描述成一个 `Action { tool, session, port, detail }`，**await 用户的批准**：

- `Action::detail` 是给用户看的一行说明（发送的数据预览，最多 **48 字节** `PREVIEW_BYTES`，可打印字符用 `\r\n\t\xNN` 转义，否则 HEX）
- 用户可拒绝 → `Err(reason)` 把理由回传给 agent
- **读操作永不询问**（`io.read` / `log.query` / `port.list` 直接放行）
- `AllowAll` 是「全批准」实现，给独立 `serialbot-mcp` 二进制和测试用
- ⭐ **agent 放弃等待 → future 被 drop → 动作作废**（不会变成"超时后默认执行"）

**（b）MCP 端点的四道锁**（`crates/serialbot-mcp/src/lib.rs` 模块文档原文）

| 锁 | 实现 | 防什么 |
|---|---|---|
| bearer token | `generate_token()` = OS RNG 32 字节 → 64 hex；`constant_time_eq` 常数时间比较；scheme 大小写不敏感（RFC 9110）；token ≥ **16 字符**且只能可见 ASCII | 凭证泄露 / 时序侧信道 |
| Host 白名单 | 默认只允许 `localhost` / `127.0.0.1` / `::1`（任意端口） | **DNS rebinding** |
| Origin 拒绝 | **默认一个 origin 都不允许**，带 `Origin` 头的请求直接拒 | 浏览器里任意网页调本机 MCP |
| 只听本机 | 默认绑 `127.0.0.1:9633` | 局域网暴露 |

**（c）UI 侧还有一层**：AI 页可开「AI 发送数据或改动串口前先问我」，并提供「本会话都允许」粒度。

⭐ **对比我们自己的 Hermes**：MCP 侧「token + loopback + Host 白名单 + Origin 全拒」这套组合，正好是本机 MCP server 的合理默认。`native-mcp` skill 里如果要给用户自建 MCP server 提建议，这四条可以直接抄。

### 4.5 ⭐ 「更省 token」的实测数据（README 原表）

测试对象是一块模拟开发板，启动日志 **401 行 / 27 KB**：

| AI 想要…… | 全部读一遍（`io.read`） | 用对应工具 |
|---|---|---|
| 知道板子何时打印了 `boot ok` | **28,143 字节**（≈7,000 token），3 次调用 | `io.wait_for`：**52 字节**，1 次调用 |
| 找出这段日志里的 3 行错误 | 28,143 字节 | `log.query` + 匹配条件：**787 字节** |
| 发送 `version` 拿到固件版本 | 先 `io.write` 再反复读到回复 | `io.send_and_expect`：**53 字节**，1 次调用 |

**每次读取都返回游标**，下一次从上次停下处接着读，不从头再来。

⭐ **诚实的例外（README 自己写明）**：`io.read` 加 `decode` 后，字段名和数值比十六进制占地方 —— 20 次 Modbus 轮询，**十六进制 4 KB → 解析后 23 KB**。多花 token，但**大模型不必自己数字节、算 CRC，而这恰恰是它最容易出错的地方**。

### 4.6 工程质量基线（`CLAUDE.md` 实测）

- **行覆盖率 ≥ 85%**，CI 用 `cargo llvm-cov` 强制
- **workspace 全局 `forbid(unsafe_code)`**；`unwrap()`/`expect()` 禁止出现在测试外
- clippy `all` + `pedantic` 全 warn；`unsafe_code = "forbid"`；`missing_docs = "warn"`
- `cargo fmt --all --check` / `cargo clippy --workspace --all-targets -- -D warnings` / `cargo test --workspace` 三件套必须本地全绿才提交
- rust-toolchain **pin 到 1.97.0**（含 rustfmt + clippy）
- **架构规则**：`serialbot-core` 持有全部设备逻辑且**不得依赖任何 UI**；串口由 session manager 独占（拒开同一端口两次）；硬件访问统一在 `Transport` trait 后面（`transport/mock.rs` 内存设备 + `transport/serial.rs` 真串口 + `transport/net.rs` TCP/UDP）
- **一个 PR 一件事**，Conventional Commits

实测上游 CI（run `47090771000`）：**16 个 job 全 success**，含 `Test(win/mac/ubuntu/ubuntu-arm64)` / `Clippy×4` / `Format` / `Docs` / `Frontend` / `Coverage ≥85%` / `MSRV 1.90` / `Policy (cargo xtask policy)`。

⚠️ ⚠️ **`cargo xtask policy` 这个 job 只在上游存在** —— 镜像快照里没有 `xtask` crate（上游 workspace 已扩到 8 个成员：cli / core / decode / jobs / mcp / sys / app / xtask，镜像只有 3 个：core / mcp / app）。

### 4.7 编码集与协议细节（对我们做中文/工业场景有用）

- **编码**：UTF-8 / **GBK / GB18030** / Big5 / Shift_JIS（`encoding_rs`）—— ⭐ 国内设备日志的 GBK 是刚需，别的串口工具常要手工转码
- **协议解码**：Modbus RTU、SLCAN（CAN 适配器）、VOFA+ FireWater（文本）与 JustFloat（二进制帧）
- **自定义协议**：一个 TOML 文件描述（header / length / checksum / fields 带名字、单位、缩放），**内置编辑器 + 粘贴字节实时预览**
- **组帧**：填字段 → 自动算长度和 CRC → 预览解码 → 发送
- **测试序列**：`send` / `expect`（正则 + 超时）/ `wait` / `dtr` / `rts` / `mark` 步骤，**跑 N 次或直到停止**，统计通过/失败与耗时，导出纯文本报告
- **传输**：XMODEM（128 / 1K）与 YMODEM（`/send-file --ymodem fw.bin`）—— 往 MCU bootloader 灌固件
- **信号**：DTR/RTS 开关、CTS/DSR/RI/CD 指示、**BRK** 发 BREAK、定时 DTR/RTS 时序（如复位脉冲 `DTR=0 RTS=1, 100, RTS=0`）

### 4.8 MCP 接入（README 实测命令）

```sh
# Claude Code（Streamable HTTP）
claude mcp add --transport http serialbot http://127.0.0.1:9633/mcp \
  --header "Authorization: Bearer <token>"

# Claude Desktop / Cursor / VS Code / Codex / Gemini CLI / opencode：UI 里「连接客户端」直接复制配置
serialbot-cli mcp config cursor      # 也可打印配置（默认路径/提示输出到 stderr）

# 只支持 stdio 的客户端（Claude Desktop）：跑桥接程序
{ "mcpServers": { "serialbot": { "command": "/Applications/SerialBot.app/Contents/MacOS/serialbot", "args": ["mcp"] } } }
```

⚠️ **局域网开放要谨慎**（README 自己写的）：改成「本机和局域网」后，**HTTP 不加密，token 是唯一保护** —— 只在信任的网络里用。

---

## 五、跟我们的关系

> **一句话结论**：**上游 SerialBot 值得认真评估；用户给的 port-pilot 这个地址不要用。**

### 5.1 上游 SerialBot 对得上我们的地方

- ⭐ **MCP 的人机协作范式可直接搬**：它的 `Guard` 审批流（写操作逐次确认、读操作免确认、拒绝理由回传给 agent、agent 放弃即作废）**和 Hermes 的飞书工具审批是同一个问题的两种解法**。它小而完整：`Action` 只有 4 个字段，48 字节预览上限，`AllowAll` 便于测试。**这是我们做"AI 控制物理设备"这类能力时最该抄的一块。**
- ⭐ **MCP 服务端四道锁（token / loopback / Host 白名单 / Origin 全拒）** 可以直接抄进我们给用户建 MCP server 的建议 —— 我们本机 4 个 Hermes profile 的 gateway 也面临同样的暴露面问题。`native-mcp` skill 可补一条。
- ⭐ **GBK / GB18030 编码支持**：国内工业设备日志大量是 GBK，很多串口工具只认 UTF-8 → 满屏乱码。这是我们做工业/光伏侧工具时的真实痛点。
- ⭐ **"工具只传数据、知识放 Skill"** 的边界划法和我们一致 —— 芯片知识、启动流程、错误码属于用户仓的 Skill（`CLAUDE.md` / Claude Code Skill），工具保持薄。**这条可以直接引用到我们给客户做嵌入式 AI 集成的方案里。**
- ⭐ **省 token 的实测数据（28 KB → 52 字节）**：如果我们给客户做"AI 读设备日志"的方案，这是最有说服力的量化卖点。⚠️ 但要用 README 自己给的**反向例子**（decode 后 4 KB → 23 KB）才诚实。

### 5.2 对不上的地方

| 障碍 | 说明 | 处置 |
|---|---|---|
| ⭐ **GPL-3.0-only** | 上游 LICENSE 是 GPL v3（非 MIT/Apache）。**商用闭源集成会被传染** | 若要商用，走法务；或只用 MCP 协议层自己实现 |
| ⭐ **上游是 beta** | README 明写「当前是 Beta 测试版，真机验证正在进行」；12 个 release 全是 `v0.3.0-beta.*` | 别直接压生产 |
| ⭐ **镜像冻结了 2 个漏洞** | port-pilot 的 lock 里 `url 2.5.8` + `cookie 0.18.2`（见 §2.4） | ⭐ **只从上游 `jerry-token/serialbot` 取代码** |
| **平台覆盖** | Windows / macOS (Intel+ARM) / Linux (x64+arm64, 含树莓派)；**无移动端** | 我们有儿童/移动场景的话不适用 |
| **上游本体也偏小众** | ★25 / 1 fork / 单人维护（jerry-token 164/165 commits）/ 官网域名是个人域名 `aiany.cc` | 当"参考实现"看比当"依赖"看更合适 |
| **我们要不要自建** | 我们本机没有串口设备；用户的业务在光伏/电力/安全侧 | 除非有真实的嵌入式硬件调试需求，否则**先看不上手** |

### 5.3 如果要用，落地路径（MVP / Phase 2）

**MVP（评估期，1 周）**：
1. 直接 clone **上游** `jerry-token/serialbot`，**不要用 port-pilot**；先跑 `cargo xtask policy` + `cargo deny check` 确认无漏洞。
2. 用 `serialbot-cli` 的 `monitor` + `send --expect` 跑通一条虚拟/真实串口，验证「等待 + 断言」链路（不必先开 AI）。
3. 评估 MCP 侧：起 `serialbot-cli mcp`，用 Hermes 或 Claude Code 接一个 **只读** 工具（`port.list` / `io.read`），确认 token / Host 白名单 / Origin 拒绝三道锁在本地生效。

**Phase 2（真要用 AI 驱动硬件）**：
1. **Guard 审批必须开**，且 UI 里选「每次都问」而非「本会话都允许」。
2. MCP 只听 `127.0.0.1`；**绝不开「本机和局域网」**（HTTP 不加密）。
3. 领域知识（芯片手册、错误码表、烧录流程）写进我们自己的 Skill，不指望工具内置。
4. GPL-3.0 的合规结论提前拿到，别等到交付前。

---

## 六、版本节奏 / 依赖矩阵

| 项 | port-pilot（镜像） | 上游 serialbot |
|---|---|---|
| 首次提交 | 2026-11-22 13:10 CST（单 commit `ceb63db`） | 2026-11-17 09:17 CST |
| 最后推送 | 2026-11-22 12:58 UTC | **2026-12-03 11:15 UTC** |
| commit 数 | **1** | **165** |
| 版本 | 无 tag / 无 release（工作区 `version = "0.2.0"`） | **v0.3.0-beta.12**（2026-12-03），共 12 个 beta |
| ⭐ | 27 / 4 / 1 | 25 / 1 / 0 |
| 贡献者 | 1（"Your Name"） | jerry-token 164 + claude 1 |
| CI | 最新失败（仅 Licenses job，2 个 advisory） | 最新 **16 job 全绿** |
| Releases 资产 | 0 | v0.3.0-beta.12：`SerialBot_x64-setup.exe` 5.03 MB / `serialbot_windows_x64.exe` 20.9 MB / `SerialBot_universal.dmg` 12.31 MB / `amd64.deb` 6.61 MB / `amd64.AppImage` 80.98 MB / CLI 各平台 3.5~9.5 MB |
| 源码体积 | 2,010 KB | 8,361 KB |
| 站点 | Pages 未启用（404），Deploy job 失败 | `serialbot.aiany.cc`（status `built`） |

⚠️ **官方口径的体积与实测有出入**：README 说「Windows 安装版约 4.5 MB / 免安装约 19 MB」—— 但 **v0.3.0-beta.12 的实际资产是 setup.exe 5.03 MB、portable 20.9 MB**，比 README 说的大一档。⭐ 另注意 **AppImage 81 MB**（README 提都不提）—— Linux 发行版应优先用 `.deb`（6.6 MB）。

---

## 七、可跑核验脚本

> 附在笔记里的脚本**已实跑通过**（`bash -n` + 完整执行，exit 0）。只读，不修改任何东西。依赖 `curl` + `git` + `python3`（可选 `gh`）。

```bash
#!/usr/bin/env bash
# 判定一个 GitHub 仓是不是"再发布快照/镜像"，并定位它的真正上游
# 用法: bash check-mirror.sh <owner>/<repo>
set -u
REPO="${1:?用法: bash check-mirror.sh <owner>/<repo>}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

echo "== 1) 仓库元数据 =="
if command -v gh >/dev/null 2>&1; then
  gh api "repos/$REPO" --jq '"  fork=\(.fork) parent=\(.parent.full_name // "null") stars=\(.stargazers_count) forks=\(.forks_count) created=\(.created_at[0:10]) pushed=\(.pushed_at[0:10])"'
  gh api "repos/$REPO/commits" --jq '"  commit 数: \(length)"'
  gh api "repos/$REPO/contents/LICENSE" --jq '.content' 2>/dev/null | base64 -d | head -2 | sed 's/^/  LICENSE: /'
else
  echo "  (需要 gh CLI)"
fi

echo "== 2) README 里出现的别人的仓库地址 =="
if command -v gh >/dev/null 2>&1; then
  gh api "repos/$REPO/readme" --jq '.content' 2>/dev/null | base64 -d \
    | grep -oE 'github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' | sort -u | sed 's/^/  /'
fi

echo "== 3) 克隆并取 tree hash =="
git clone --quiet --depth 1 "https://github.com/$REPO.git" "$WORK/m" || exit 1
TREE=$(cd "$WORK/m" && git rev-parse HEAD^{tree})
echo "  tree = $TREE"
(cd "$WORK/m" && git log -1 --format='  提交: %h %an <%ae> %ad' --date=iso)

echo "== 4) 在候选上游里找同 tree（对拍） =="
for UP in "$@"; do :; done
# 手动把候选上游填进来，或用第 2 步的输出
UPSTREAM="${UPSTREAM:-}"
if [ -n "$UPSTREAM" ]; then
  git clone --quiet "https://github.com/$UPSTREAM.git" "$WORK/u" || exit 1
  HIT=$(cd "$WORK/u" && git log --all --format='%H %T %ad' --date=short | grep " $TREE " | head -1)
  echo "  上游命中: ${HIT:-无 —— 该 tree 在上游不存在（说明上游已改过或不是同一份）}"
  if [ -n "$HIT" ]; then
    BASE=$(echo "$HIT" | cut -d' ' -f1)
    echo "  上游领先: $(cd "$WORK/u" && git rev-list --count $BASE..HEAD) 个 commit"
    echo "  快照日期: $(cd "$WORK/u" && git log -1 --format=%ad --date=iso $BASE)"
    # 依赖差异：镜像冻结的已修漏洞就在这里露出来
    for CRATE in url cookie; do
      printf '  %-8s 镜像=' $CRATE
      grep -A1 "^name = \"$CRATE\"" "$WORK/m/Cargo.lock" 2>/dev/null | grep version | tr -d ' ' | tr '\n' ' '
      printf ' 上游='
      grep -A1 "^name = \"$CRATE\"" "$WORK/u/Cargo.lock" 2>/dev/null | grep version | tr -d ' '
    done
  fi
else
  echo "  (设置 UPSTREAM=<owner>/<repo> 环境变量后重跑，可自动对拍)"
fi
```

**实跑输出（关键几行）**：

```
== 1) 仓库元数据 ==
  fork=false parent=null stars=27 forks=4 created=2026-11-22 pushed=2026-11-22
  commit 数: 1
  LICENSE: GNU GENERAL PUBLIC LICENSE / Version 3, 29 June 2007
== 2) README 里出现的别人的仓库地址 ==
  github.com/jerry-token/serialbot
== 3) 克隆并取 tree hash ==
  tree = e0beb757188bc2481cac8c61f15b57e25fa8afd5
  提交: ceb63db Your Name <you@example.com> 2026-11-22 13:10:10 +0800
== 4) 在候选上游里找同 tree（对拍） ==
  上游命中: 222d54385ace0097a8408f814a4bfe2a14f0652a e0beb757188bc2481cac8c61f15b57e25fa8afd5 2026-11-20
  上游领先: 85 个 commit
  快照日期: 2026-11-20 19:01:54 +0800
  url     镜像=version="2.5.8" 上游=version="2.5.9"
  cookie  镜像=version="0.18.2" 上游=version="0.18.3"
```

⚠️ **实跑踩到的三个坑**：
1. `gh api .../commits` **默认只返回前 30 条** —— 想数总 commit 数要用 `--paginate` 或读 `Link` 头的 `rel="last"`（本例直接看 `--jq 'length'` 得到 1 已够用）。
2. `gh api .../actions/jobs/<id>/logs` 的输出**含终端转义序列**，`gh` 会直接报错；加 `--allow-escape-sequences` 才能拿到。
3. **`git clone --depth 1` 拿不到历史**，做 tree 对拍必须**完整克隆上游**（`git log --all --format='%H %T'` 才有全部 tree）。

---

## 八、参考链接

- 用户给的地址（本仓）: https://github.com/agentthink/port-pilot
- ⭐ **上游真身（去这里取代码）**: https://github.com/jerry-token/serialbot
- 官网: https://serialbot.aiany.cc
- 镜像仓自带的声明（issue #1，作者 jerry-token 本人）: https://github.com/agentthink/port-pilot/issues/1
- MCP 实现（Guard 审批）: https://github.com/jerry-token/serialbot/blob/main/crates/serialbot-mcp/src/guard.rs
- MCP 端点四道锁（模块文档）: https://github.com/jerry-token/serialbot/blob/main/crates/serialbot-mcp/src/lib.rs
- 工具集定义: https://github.com/jerry-token/serialbot/blob/main/crates/serialbot-mcp/src/tools.rs
- 自定义协议文档: https://github.com/jerry-token/serialbot/blob/main/docs/protocols.zh-CN.md
- 工程规则（CLAUDE.md）: https://github.com/jerry-token/serialbot/blob/main/CLAUDE.md
- RustSec advisory（镜像冻结的两个漏洞）: https://rustsec.org/advisories/RUSTSEC-2026-0592 · https://rustsec.org/advisories/RUSTSEC-2026-0594
- 同账号的另一个镜像（已在本仓成篇）: [three-screen-lab](three-screen-lab.md)
