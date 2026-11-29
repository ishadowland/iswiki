# File Viewer — 浏览器内纯前端预览 275 种格式的前端组件库

> 学习笔记 · 调研时间 2026-11-29
> 仓库: https://github.com/flyfish-dev/file-viewer · 官网: https://file-viewer.app · 文档: https://doc.file-viewer.app · Demo: https://demo.file-viewer.app
> License: Apache-2.0（自有源码）· 语言: TypeScript 14.3 MB · ⭐ 3,117 · 版本 v3.3.7（2026-11-26）· 938 commits

---

## 📌 Abstract（摘要）

**核心命题**：⭐ 「纯前端预览」这条路的成本不在解析能力，而在**许可分层**和**体积分层**——文章讲对了前者的一半，漏掉了更硬的一半。

文章（公众号《我是程序汪》2026-11-29）的可核验部分质量很高：275 个扩展名 / 225 稳定 / 50 实验 / 47 条管线、7207 个文件、Apache-2.0、CAD 运行时 AGPL-3.0-only、浏览器版本门槛、Flutter 0.1.0 预览版 —— **逐条实测全部命中**，其中 7207 个文件和 275/225/50/47 四个数字是**精确相符**，不是"约等于"。这在调研文章里少见。

**方法论骨架**：

| 层 | 文章说了什么 | 实测补充 |
|---|---|---|
| 定位 | 无服务端转换，浏览器内解析 | ✅ 对。但渲染靠 3 类浏览器能力：Web Worker / WASM / 随包字体 |
| 能力 | 275 扩展名、47 管线 | ✅ 对。⭐ 但**支持等级分四档，high-fidelity 只占 51 个扩展名** |
| 分包 | 轻量组件 + 预设按需 | ✅ 对。⭐ 实测 core 2.5 MB / web-full **107.5 MB** |
| 协议 | 源码 Apache-2.0，CAD 运行时 AGPL | ✅ 对。⭐ 漏了 `@file-viewer/ppt` **内置水印 + 去水印需商业授权** |
| 风险 | 浏览器版本门槛 | ✅ 对。⭐ 漏了 **bus factor ≈ 1**（主维护者占 87.4% 提交） |

⭐ **最值得带走的一条洞察**：文章把 "225 个稳定扩展名" 当成能力指标，但官方 `format-catalog.json` 里 `supportLevel` 分四档 —— **high-fidelity 只有 51 个扩展名，structured 有 216 个**。所谓"结构可读预览"的意思是"能读出结构和元数据，但不承诺视觉还原"。也就是说，**"注册 275 种格式" 和 "275 种格式都能像 Word 一样还原" 差了一个数量级**。选型时必须按 `supportLevel` 过滤，不能按扩展名列表选。

⭐ **第二条**：文章说 CAD 运行时是 AGPL-3.0-only，这是对的且重要；但真正的商业红线在别处 —— **`@file-viewer/ppt`（旧版 PPT 运行时）带内置水印，移除水印需商业授权**。政企项目要投 PPT 预览，这一条比 AGPL 更可能直接卡住交付。

⭐ **第三条**：真实使用分布和文章的推荐相反 —— npm 周下载 `@file-viewer/core` **42,806**、`@file-viewer/react` **31,342**，而文章推荐的 `@file-viewer/web-full` 只有 **1,203**。绝大多数用户装的是"core + 按需 renderer"，full 包 107.5 MB 反而是少数派。文章"装全包一步到位"的建议对新手友好，但**对生产环境是错的方向**。

---

## 一、一句话定位

面向企业后台 / 内网 / 私有化系统的**纯前端文件预览组件库**：文件不经过后端转码，解析与渲染全部在浏览器内完成，覆盖 275 个已注册扩展名、47 条预览管线，提供 Web Component / Vue / React / Svelte / jQuery 五族共 16 个 npm 包。

---

## 二、事实核查：文章 vs 一手源

> 核查时间 2026-11-29。易变指标（⭐ / fork / 版本 / 下载量）均为**当日实测**。

### 2.1 成立的部分（逐条实测命中）

| 文章原文 | 实测值 | 判定 |
|---|---|---|
| 仓库 `flyfish-dev/file-viewer` | 同名 | ✅ |
| TypeScript 写的 | TypeScript 14.3 MB（JS 4.7 MB 次之） | ✅ |
| Apache-2.0 协议 | `LICENSE` 文件实为 Apache License 2.0（160 行） | ✅ |
| 2026 年 5 月建仓 | created_at 2026-05-18 | ✅ |
| Star 3k 出头 | ⭐ 3,117 | ✅ |
| open issues 是 0 | open_issues_count = 0（open PR 也是 0） | ✅ |
| 在线 demo / 文档站 / npm 包 / Docker 镜像 | 全部存在，站点均 200 | ✅ |
| 开发预览阶段的 Flutter SDK | pub.dev `file_viewer_flutter` **0.1.0-dev.2**（2026-10-29） | ✅ |
| 整个仓库 **7207** 个文件 | git tree **blob = 7207**（tree 条目 8219，含目录） | ✅ 精确 |
| **275** 个扩展名 | format-catalog.json 去重后 **275** | ✅ 精确 |
| **225** 个稳定 / **50** 个实验 | status 字段加总 225 / 50 | ✅ 精确 |
| **47** 条预览管线 | renderers 数组长度 **47** | ✅ 精确 |
| 覆盖 DICOM 医学影像 | `dicom` renderer 存在（2 个扩展名） | ✅ |
| 七种界面语言（简/繁/英/日/德/俄） | zh-CN, en-US, ja-JP, zh-TW, zh-HK, de-DE, ru-RU = **7** | ✅ |
| `options.locale` 切换不重载文件 | README 明写"保留当前文件和阅读状态" | ✅ |
| 默认资产路径 `file-viewer/` | `docs/zh/guide/distribution.md` 确认 | ✅ |
| `mountViewer` / `FileViewer` / `officePreset` 三个 API | 全部在实包中导出（见 §五） | ✅ |
| Chrome 113 / Edge 111 / Firefox 114 / Safari 27，IE11 不支持 | README 兼容矩阵逐字一致 | ✅ |
| CAD 运行时 AGPL-3.0-only | `@flyfish-dev/cad-viewer` 0.8.4、`dwf-viewer` 0.6.8 均 AGPL-3.0-only | ✅ |
| 只读查看器，不是编辑器 | README 多处"只读分析，不执行文件" | ✅ |

### 2.2 有出入的部分

| 文章原文 | 实测 | 性质 |
|---|---|---|
| "我写这篇的时候**前一天**还有代码推送" | 文章发布 2026-11-29 10:03 CST；`pushed_at` = **2026-11-26** 20:58 CST | ⚠️ 实为**发布前 3 天**。发布节奏本身很密（近 10 天 5 个 release），"前一天"大概是作者按写作时点算的 |
| "fork **317**" | **318** | ⚠️ 差 1，纯漂移 |
| "*-full 全包保留 **v2.4** 的兼容基线" | 221 个扩展名 / 32 条管线 ✅ 对；但 **README 全文 0 次出现 "2.4"** | ⚠️ v2.4.0 是 2026-08-25 的历史版本。当前口径是"`*-full` 已内置 `preset-all` 的兼容基线"。**"v2.4 基线"是文章作者自己加的版本锚点，上游无此说法** |
| "另外有 preset-lite、preset-office、preset-engineering **三个**预设" | 实际 **6 个**：all / lite / standard / office / engineering / vite-plugin | ⚠️ 漏了 `preset-all`（Full 包基线本体）和 `preset-standard`（常用 Office/PDF/OFD 基线，恰好是最常用的那档） |
| "七种适配：… React 16.8 到 19 …" | 8 个框架族、**16 个 npm 包**（每族 标准 + Full 各一） | ⚠️ 数法不同但方向对。⭐ 注意 React 实际拆成两个独立包：`@file-viewer/react`（18/19）与 `@file-viewer/react-legacy`（16.8/17） |

### 2.3 ⭐ 文章漏掉、但更重要的三条

1. **`@file-viewer/ppt` 带内置水印，移除水印需商业授权**（README「开源说明」段原文）。这是比 AGPL 更硬的商业红线 —— AGPL 只在你**分发**时触发义务，水印是**每次展示都生效**。
2. **`@file-viewer/doc`（自研 legacy .doc 解析器）是 MIT**，不是 Apache-2.0。上游明写"其他依赖按各自许可证使用，不因被 File Viewer 引用而改为 Apache-2.0"。
3. **bus factor ≈ 1**：`wybaby168` 一人贡献 820 / 938 次提交（87.4%），第二位 `brownie-cake` 72 次，其余是 bot 和 1~2 次的外部贡献者。这个项目的稳定性**绑定在一个人身上**。

### 2.4 普适性缺口（结论对，但适用边界比文章写的窄）

| 文章结论 | 适用边界 |
|---|---|
| "275 种格式都能预览" | **注册 ≠ 能还原**。`supportLevel` 分四档，实测扩展名分布：**high-fidelity 51 / structured 216 / basic 2 / experimental 6**。216 个"结构可读"只保证读出结构、元数据、对象候选，**不承诺视觉还原**。上生产必须按 `supportLevel` 逐个过滤，不能按扩展名列表选 |
| "覆盖 STEP/IFC" | STEP 在 `model` renderer 内（28 个扩展名）；⭐ **IFC 是显式按需** —— 需单独装 `@file-viewer/renderer-3d/ifc` 并自托管其 Worker/WASM（README 第 83 行），不进任何 preset |
| "重型引擎按需加载" | 对，但要看**磁盘账单**：`core` 2.5 MB / `assets-standard` 13.0 MB / **`web-full` 107.5 MB（512 文件）**。web-full 的 dist 里 wasm 46 MB + renderers 34 MB + vendor 22 MB。按需加载省的是**首屏网络**，不是**安装体积** |
| "浏览器版本门槛" | 完整矩阵还含"移动端 Safari 18.4"、"**不支持 EdgeHTML 12–18**"，以及"待确认：Brave / Opera / Vivaldi / Android 浏览器 / 内嵌 WebView" |

---

## 三、核心架构：五层 npm 生态

官方 `ecosystem/wrappers.json` 是唯一机器可读事实源，实测构成：

```
flyfish-dev/file-viewer  (TypeScript, Apache-2.0)
│
├── @file-viewer/core                    1 个   纯 TS 核心：类型 / 格式注册表 / source loader
│                                             / dispatcher / 生命周期 / 搜索 / 缩放 / 打印导出 API
│                                             2.5 MB · 零重依赖
│
├── @file-viewer/renderer-*             34 个   单条或一组强相关渲染链路
│                                             每条自报真实重依赖 + worker + wasm + vendor assets
│                                             例：renderer-pdf / renderer-cad / renderer-3d
│                                             / renderer-office-word-openxml / renderer-email ...
│
├── @file-viewer/preset-*                6 个   renderer 组合包（业务能力档）
│                                             all       ← Full 包的兼容基线本体
│                                             standard  ← 常用 Office/PDF/OFD/压缩包/邮件基线
│                                             lite      ← 文本/Markdown/图片/音视频
│                                             office    ← Word/Sheet/PPT/PDF/OFD/iWork
│                                             engineering← CAD/3D/XMind/Draw.io/Geo/Typst/EDA
│
├── @file-viewer/web | vue3 | vue2.7 | vue2.6
│   | react | react-legacy | jquery | svelte   16 个   框架适配（每族 × 标准/Full 两档）
│                                             每族一套 options / events / controller 方法
│
└── @file-viewer/assets-*               13 个   独立可选的运行时资产包（cad/typst/model/drawing/
                                                   iwork/ppt/hangul/wordperfect/chm/data/design/
                                                   standard/…）—— 把 Worker/WASM/字体从 npm 主包拆出
```

⭐ **89 个 npm 发布目标**（1 core + 34 renderer + 24 utility + 6 preset + 16 wrapper + 8 历史兼容），与 CHANGELOG v3.3.4 的 "89-package cohort" 完全对上。

**渲染能力靠三样浏览器原生能力**（文章的"怎么做到的"一节说得对）：

| 能力 | 承担 |
|---|---|
| Web Worker | 解析重活（解包、读元数据、流式分批渲染），不卡主线程 |
| WASM | 原 C/C++ 引擎（CAD 用 LibreDWG WASM，Typst 用 myriaddreamin/typst.ts，archive 用 libarchive.js） |
| 随包字体 | 文档特殊字体不依赖终端机器环境 |

⭐ 这三者**全部可自托管** —— Worker / WASM / 字体 / vendor 资产发布到自己的 `file-viewer/` 目录下即可，**不需要服务端**。这是政企内网离线部署的关键。

### 3.1 支持等级：四档，不是一个布尔

`format-catalog.json` 里每个 renderer 都有 `supportLevel` + `status` 两个正交字段。实测扩展名分布：

| supportLevel | 扩展名数 | 含义（官方口径） |
|---|---|---|
| high-fidelity | **51** | 能读主体结构并渲染接近原文件视觉内容，支持缩放/平移/打印/HTML 导出 —— 可作正式预览能力 |
| structured | **216** | 能安全读取目录、元数据、文本、对象候选或几何子集 —— **明确标注为结构预览/附件初筛** |
| basic | 2 | （DICOM 等）最基础的读取 |
| experimental | 6 | 显式按需安装的实验项 |

⭐ **只有 51 个扩展名能算"高保真"**。文章完全没提这个分层，而它才是选型的决定性指标。

### 3.2 13 个 experimental renderer 明细

| renderer | supportLevel | 扩展名数 | 备注 |
|---|---|---|---|
| `signature` | structured | **21** | 数字签名容器，最大一块实验区 |
| `binary-inspector` | structured | 7 | hex/ASCII/字段树，只读不执行 |
| `photoshop-resource-design` | structured | 5 | PSD 资源预设 |
| `indesign-exchange-design` | structured | 3 | |
| `photoshop-design` | experimental | 3 | |
| `dicom` | basic | 2 | 医学影像 |
| `adobe-animate-xfl-design` | structured | 2 | |
| `indesign-native-design` | structured | 2 | |
| `bpmn` | structured | 1 | BPMN 流程图 |
| `adobe-xd-design` | structured | 1 | |
| `illustrator-pdf-design` | experimental | 1 | |
| `indesign-idml-design` | experimental | 1 | |
| `postscript-design` | experimental | 1 | |

合计 50 个扩展名 —— **正好是文章的"50 个实验性"**。其中 21 个是数字签名容器、7 个是二进制检查器，这两类（合规取证 / 安全分析）恰好是政企场景真正想要的。

---

## 四、三种使用方式

| 方式 | 入口 | 适用 | 体积 |
|---|---|---|---|
| **组件包 + preset**（推荐生产用） | `@file-viewer/vue3` + `@file-viewer/preset-office` 等 | Vue/React/Svelte/jQuery 业务系统，按业务需要挂能力 | core 2.5 MB + preset + assets |
| **Web Component / 命令式** | `@file-viewer/web` 的 `<flyfish-file-viewer>` 或 `mountViewer()` | 无框架的老系统、内嵌进既有页面 | 1.5 MB 起 |
| **Full 包 / 静态站点** | `@file-viewer/web-full` 或 Docker `flyfishdev/file-viewer` | Demo、内网纯静态站、一次装全 | **107.5 MB** |

---

## 五、安装与最小使用

### 5.1 原生 JS（实测 API 存在于实包）

```bash
npm install @file-viewer/web-full
```

```js
import { mountViewer } from '@file-viewer/web-full'

// 容器要给高度，url 必须浏览器可访问，跨域要配 CORS
mountViewer(document.querySelector('#viewer'), {
  url: '/documents/handbook.pdf',
  filename: 'handbook.pdf'   // 也可以直接传 File 对象，不走 url
})
```

实包导出核验（`@file-viewer/web-full@3.3.7` 的 `dist/index.d.ts`）：

```
mountViewer(container: HTMLElement, initialOptions?: ViewerMountOptions, coreOptions?: ViewerCoreOptions): ViewerController
defineFileViewerElement / preloadFullRenderer / setDefaultFullAssetBaseUrl
resolveFullAssetPackBaseUrl / getFullRendererScriptUrl / withFullMountOptions / withFullControllerOptions
```

⭐ **两条输入路径**：`url?: string` 与 `file?: File`；**两者同时存在时优先渲染 `file`**。传 Blob / ArrayBuffer 建议先包成带扩展名的 `File`。

### 5.2 Vue 3

```bash
npm install @file-viewer/vue3 @file-viewer/preset-office
```

```js
import officePreset from '@file-viewer/preset-office'   // 默认导出 officeRenderers
import { FileViewer } from '@file-viewer/vue3'           // 实包导出：Q as FileViewer

const options = { preset: officePreset }   // preset 也可以传数组，组合多个预设
```

实包导出核验（`@file-viewer/vue3@3.3.7` 的 `dist/index.mjs` 末行）：

```
export { Q as FileViewer, Gr as createFlyfishFileViewer, Jr as default, Kr as mountFlyfishFileViewer }
```

peerDependency：`vue >=3.3 <4`。

### 5.3 运行资产部署（最常踩的一步）

| 构建工具 | 命令 |
|---|---|
| Vite | `@file-viewer/vite-plugin` 的 `fileViewerRenderers({ copyAssets:true })` 自动拷贝 |
| 其它（Webpack / Rollup / …） | `npx --no-install file-viewer-copy-assets ./public/file-viewer` |

⭐ **少了 Worker / WASM 文件，对应格式会直接预览失败** —— 这步别漏。

用 CDN 或原样部署完整 `dist/` 目录时**无需复制**（renderer chunk 与资产都在目录内）。官方也强调 Full 包已内置 `preset-all`，**不要再装或传别的 preset**。

### 5.4 脚手架

```bash
npm create file-viewer@latest my-viewer      # 新项目
npx file-viewer-cli@latest add .             # 老项目加进来
```

两个包实测都在：`create-file-viewer@3.3.7`（bin `create-file-viewer`）、`file-viewer-cli@3.3.7`（bin `file-viewer-cli`）。

### 5.5 框架事件契约（各框架一致）

| 框架 | 输入 | 事件 |
|---|---|---|
| Vue 3 | `url` / `file` / `options` | `load-start` `load-complete` `unload-start` `unload-complete` `operation-before` `operation-cancel` `operation-availability-change` `search-change` `location-change` `zoom-change` `view-state-change` `theme-change` |
| Vue 2.7 | 加 `buffer` `name` `filename` `type` `size` `containerClass` `containerStyle` | `viewer-event` / `viewerEvent` |
| React | `ViewerMountOptions` + div 原生属性 | `onEvent` / `onStateChange`；`useFileViewer()` 返回 `{ ref, props, state, handle }` |
| jQuery | `$(el).fileViewer(options & { replace?: boolean })` | `onEvent` / `onStateChange` / `getFileViewerController(el).subscribe()` |

---

## 六、跟我们的关系

> **光结论**：这个库**技术选型上可行、商务上要挑项目做**，不是"闭眼上"的那类依赖。

### 6.1 对得上我们场景的地方

- ⭐ **政企内网离线预览**：Worker / WASM / 字体 / vendor 资产全部可自托管，**零服务端转码**。这正好命中我们做过的电力 / 光伏类政企系统里"合同附件、图纸、招标文件、验收报告"这一类需求 —— 传统做法是后端搭一套转 PDF 服务，部署重且占机器。
- ⭐ **图纸与工程文档**：`cad` renderer 覆盖 DWG/DXF/DXF，扩展名分布含 dwg/dxf；`model` 覆盖 STEP/STP/IFC/IGS/IGES/OBJ/STL/GLTF/FBX/3DS。电力一次图纸、储能设备模型这类附件正好在射程内。
- ⭐ **OFD**：`ofd` renderer 独立成链 —— 国产版式文档（政企公文、报表）在别的预览库里常缺。
- ⭐ **合规取证附件**：13 个 experimental renderer 里的 `signature`（21 个扩展名，数字签名容器）和 `binary-inspector`（7 个，hex/字段树/字节范围联动、只读不执行）—— **这两类对安全侧的文件分析场景价值最高，而文章完全没提**。
- ⭐ **不引入服务端**这点对 Hermes / 飞书机器人生态也友好：预览逻辑跑在客户端，不占我们的 VPS（我们的 VPS 本来就只做调度）。
- 我们的 iswiki 仓本身有大量 PDF / 报告类产物，如果以后要上"在线预览文档"，这是候选之一（但那是静态站，跟本库的动态渲染器不是一回事）。

### 6.2 对不上的地方 / 必须挑项目的点

| 风险 | 说明 | 处置 |
|---|---|---|
| ⭐ **PPT 水印** | `@file-viewer/ppt` 内置水印，去水印需**商业授权** | 政企客户要看 PPT 就必须谈商业授权，预算里要留这条 |
| ⭐ **AGPL 传染** | `@flyfish-dev/cad-viewer` / `dwf-viewer` 是 AGPL-3.0-only | 自用内网没问题；**对外提供网络服务**（SaaS 化）触发源码开放义务。我们这类项目一旦转售或开放试用，要先过法务 |
| ⭐ **保真度分层** | 216/275 是 structured，不是高保真 | 选型时按 `supportLevel` 过滤；**必须拿自己业务的真实文件测**（官方也这么要求，并提供 bug / 兼容性表单） |
| ⭐ **bus factor ≈ 1** | 一人占 87.4% 提交 | 内网自建可控；若要上生产，**把用到的 renderer 与资产包版本 pin 死并 vendor 进自己的仓**，别依赖上游持续维护 |
| **体积** | web-full 107.5 MB | 生产用「core + 按需 preset + assets」，别上 full |
| **版本节奏极快** | 30 个 release / 3 个月（2026-08-24 → 11-26），近 10 天 5 个 | 锁版本；⭐ **README 自称稳定版 v3.3.3，实际 release 已到 v3.3.7** —— 上游 README 自己也滞后，别照抄它的版本号 |
| **测试数据外流** | SECURITY.md 明写"不要把敏感文件传公开 issue" | 内网项目要自定义合规流程：官方给的是 `admin@flyfish.dev` + GitHub Private Vulnerability Reporting |
| **Flutter SDK** | 0.1.0-dev.2，移动端 0.1.0 预览版 | 别压正式业务 |

### 6.3 如果要用，落地路径（MVP / Phase 2）

**MVP（验证期，1~2 周）**：

1. 起一个本地 Vue 3 或纯 JS 壳子，只装 `@file-viewer/core` + `@file-viewer/preset-office` + `@file-viewer/assets-standard`（约 16 MB）。
2. 用**我们自己的真实业务文件**跑一遍 —— 合同 PDF、OFD 报表、Excel 台账、DWG 图纸各挑 3~5 份，**逐个记 supportLevel 与实际还原度**。这一步不能省：官方自己都说"注册不代表所有格式都能高还原"。
3. 只读验证：`file` / `url` 双路径、CORS、容器高度、Worker 资产路径 —— 这四个是预览失败的高频原因。
4. 离线验证：断外网 + 只留本地 `file-viewer/` 资产目录，确认 Word/Excel/CAD 都能开。

**Phase 2（生产期）**：

1. **锁版本 + vendor 资产**：把选定的 renderer 包和 assets 包版本 pin 死，资产随应用发布（`file-viewer/` 目录进 CI 产物）。
2. **许可过审**：CAD 链路（AGPL）、PPT 链路（水印/商业授权）、`@file-viewer/doc`（MIT）三条分别定性，写进采购/交付说明。
3. **降级预案**：DWG/DXF 这类高保真依赖大、可能出问题的格式，预留"下载到本地用专业软件打开"的兜底路径（这也是大多数项目最终的做法）。
4. 监控：前端渲染失败率要能观测（`load-complete` / 失败事件上报），否则"打不开"会变成用户投诉而不是工单。

---

## 七、版本节奏 / 依赖矩阵

| 项 | 实测值（2026-11-29） |
|---|---|
| 最新 release | **v3.3.7**（2026-11-26） |
| README 自称稳定版 | v3.3.3 ← ⭐ **上游 README 滞后** |
| npm dist-tags latest | 3.3.7（`@file-viewer/*` 全线同步） |
| release 数量 | 30 个（2026-08-24 → 2026-11-26），另含多个 `-candidate-*` 预发布 tag |
| commits | 938 |
| 贡献者 | 8 人，主维护者 820 次（87.4%） |
| 仓库创建 | 2026-05-18 |
| Docker 镜像 | `flyfishdev/file-viewer`，45,953 pulls，最近更新 2026-11-26 |
| npm 周下载 | core **42,806** / react **31,342** / vue3 3,324 / web 1,391 / **web-full 1,203** |
| 包体积 | core 2.5 MB / web 1.5 MB / assets-standard 13.0 MB / **web-full 107.5 MB** |

⭐ **下载量分布说明**：绝大多数用户在用 core + 按需组合，**full 包是少数派**。文章的"装全包"建议适合试水，不适合生产。

---

## 八、可跑核验脚本

> 附在笔记里的脚本**已实跑通过**（`bash -n` 语法检查 + 完整执行，exit 0）。只读，不修改任何东西。依赖 `curl` + `python3`（可选 `gh`）。

```bash
#!/usr/bin/env bash
# 核验 flyfish-dev/file-viewer 的关键事实源（只读）
set -u
BASE="https://raw.githubusercontent.com/flyfish-dev/file-viewer/main"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

curl -sL "$BASE/ecosystem/format-catalog.json" -o "$TMP/fc.json"
curl -sL "$BASE/ecosystem/wrappers.json"     -o "$TMP/wr.json"

python3 - "$TMP" <<'PY'
import json, sys, pathlib
from collections import Counter
tmp = pathlib.Path(sys.argv[1])
fc = json.loads((tmp/"fc.json").read_text()); wr = json.loads((tmp/"wr.json").read_text())

exts = set()
for r in fc["renderers"]: exts.update(r.get("extensions") or [])
stable = sum(len(r.get("extensions") or []) for r in fc["renderers"] if r.get("status")=="stable")
exp     = sum(len(r.get("extensions") or []) for r in fc["renderers"] if r.get("status")=="experimental")
print(f"扩展名 {len(exts)} (README 275) | 管线 {len(fc['renderers'])} (47) | stable {stable} (225) | experimental {exp} (50)")

c = Counter()
for r in fc["renderers"]:
    for _ in (r.get("extensions") or []): c[r.get("supportLevel")] += 1
print("supportLevel:", dict(c))          # high-fidelity 51 / structured 216 / basic 2 / experimental 6

tot = 1
for k in ["renderers","utilityPackages","presets","wrappers","compatibilityPackages"]:
    print(f"{k:22s}: {len(wr[k])}"); tot += len(wr[k])
print("npm 发布目标合计:", tot)            # 89
print("框架族:", len({w["framework"] for w in wr["wrappers"]}), "| wrapper 包:", len(wr["wrappers"]))
PY

for p in @file-viewer/core @file-viewer/web @file-viewer/web-full @file-viewer/assets-standard; do
  printf '%-30s ' "$p"
  curl -s --max-time 20 "https://registry.npmjs.org/$p" | python3 -c "
import sys,json; d=json.load(sys.stdin); lv=d['dist-tags']['latest']; v=d['versions'][lv]; t=v['dist']
print(f\"{lv:8s} unpacked={t.get('unpackedSize',0)/1048576:7.1f} MB files={t.get('fileCount')} lic={v.get('license')}\")"
done

for p in @file-viewer/renderer-cad @flyfish-dev/cad-viewer dwf-viewer @file-viewer/doc @file-viewer/ppt; do
  printf '%-32s ' "$p"
  curl -s --max-time 20 "https://registry.npmjs.org/$p" | python3 -c "
import sys,json; d=json.load(sys.stdin); lv=d['dist-tags']['latest']
print(f\"{lv:8s} {d['versions'][lv].get('license')}\")"
done

gh api repos/flyfish-dev/file-viewer --jq '"stars=\(.stargazers_count) forks=\(.forks_count) openIssues=\(.open_issues_count) licenseApi=\(.licenseInfo.spdxId // "NONE") lang=\(.language)"'
gh api repos/flyfish-dev/file-viewer/contents/LICENSE --jq '.content' | base64 -d | head -2   # licenseInfo=NONE 时必须读它
gh api repos/flyfish-dev/file-viewer/contributors --jq '.[] | "\(.login) \(.contributions)"' | head -5
```

**实跑输出（关键几行）**：

```
扩展名 275 (README 275) | 管线 47 (47) | stable 225 (225) | experimental 50 (50)
supportLevel: {'structured': 216, 'high-fidelity': 51, 'experimental': 6, 'basic': 2}
npm 发布目标合计: 89
@file-viewer/core            3.3.7  unpacked=  2.5 MB files=201 lic=Apache-2.0
@file-viewer/web-full        3.3.7  unpacked=107.5 MB files=512 lic=Apache-2.0
@file-viewer/renderer-cad    3.3.7  Apache-2.0
@flyfish-dev/cad-viewer      0.8.4  AGPL-3.0-only
dwf-viewer                   0.6.8  AGPL-3.0-only
@file-viewer/doc             3.3.7  MIT
stars=3117 forks=318 openIssues=0 licenseApi=NONE lang=TypeScript
Apache License / Version 2.0, January 2004
```

⚠️ **实跑踩到的两个坑**：
1. `gh api ... --jq '.licenseInfo.spdxId'` 对本仓返回 **NONE**，但 `LICENSE` 文件明明白白是 Apache-2.0 —— **GitHub 没自动识别 ≠ 无许可**，必须读文件。
2. `gh api 'repos/.../commits?per_page=1' -i | grep -i '^link:'` 才是拿总提交数的正确姿势（`Link` 头的 `rel="last"` 页码 = 总数），直接数 API 返回条数只会拿到 1。

---

## 九、参考链接

- 原文（公众号《我是程序汪》2026-11-29 10:03 CST）: https://mp.weixin.qq.com/s/1CpnME_mbFECuM4gp36o-w
- 仓库: https://github.com/flyfish-dev/file-viewer
- 官网: https://file-viewer.app · 文档: https://doc.file-viewer.app · Demo: https://demo.file-viewer.app
- 格式目录（唯一机器可读事实源）: https://github.com/flyfish-dev/file-viewer/blob/main/ecosystem/format-catalog.json
- 生态清单（npm 目标 / wrapper / preset）: https://github.com/flyfish-dev/file-viewer/blob/main/ecosystem/wrappers.json
- 生成的格式目录文档: https://github.com/flyfish-dev/file-viewer/blob/main/docs/zh/generated/format-catalog.md
- 格式完整度与渲染路线: https://github.com/flyfish-dev/file-viewer/blob/main/docs/zh/guide/format-fidelity.md
- 按需渲染架构计划: https://github.com/flyfish-dev/file-viewer/blob/main/docs/zh/guide/on-demand-renderers.md
- 部署与资产分发: https://github.com/flyfish-dev/file-viewer/blob/main/docs/zh/guide/distribution.md
- 浏览器兼容矩阵: https://github.com/flyfish-dev/file-viewer/blob/main/README.zh-CN.md
- 安全策略: https://github.com/flyfish-dev/file-viewer/blob/main/SECURITY.md
- Docker: https://github.com/flyfish-dev/file-viewer/blob/main/docs/zh/guide/docker.md
- npm: https://www.npmjs.com/org/file-viewer · Docker Hub: https://hub.docker.com/r/flyfishdev/file-viewer
- Flutter SDK（开发预览）: https://pub.dev/packages/file_viewer_flutter · https://flutter.file-viewer.app
- CAD 运行时（AGPL）: https://www.npmjs.com/package/@flyfish-dev/cad-viewer · https://www.npmjs.com/package/dwf-viewer
- 同作者姊妹篇（本仓）: [multiAccountUnifiedAuth](../ai-vibecoding-agents/multiAccountUnifiedAuth.md) · [programWangPrivateProjects](../developer-productivity/programWangPrivateProjects.md)
