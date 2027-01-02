# iswiki — 技术调研笔记

> 学习笔记库 · 长期积累的项目 / 工具 / 运维 / 安全 / 3D / AI 调研
> 按主题分类,每个目录有自己的 README.md 索引
> **共 118 个文档,4 个顶层分类 + 3 个 misc 专题目录**
> 🌐 在线阅读(mdBook): https://ishadowland.github.io/iswiki/

---

## 🗂 文档树

```
iswiki/
├── README.md
├── ai-vibecoding-agents/         🤖 AI coding agent / 编排 / skill(44)
├── developer-productivity/       ⚡ 开发者生产力 / 个人项目(8)
├── ops-cybersec-dba/             🛠️ Ops / Cybersec / DBA / 监控(39)
├── web-frontend-ui/              🌐 Web 前端 / UI 库 / 3D / WebGPU(23)
└── misc/
    ├── OS-gaming-console/        🎮 掌机 / 自定义 firmware(2)
    └── open-source-games/        📚 开源游戏清单 / 生态索引(1)
```

---

## 🤖 [ai-vibecoding-agents/](ai-vibecoding-agents/) — AI coding agent / 编排 / skill(44)

| 文档 | 一句话 |
|---|---|
| [explainer-video](ai-vibecoding-agents/explainer-video.md) | 133 个 YouTube 爆款 3D 动画风格模板（Vox/Kurzgesagt/3Blue1Brown 等），纯 Three.js + Canvas 代码，$0 AI 视频成本，Claude Code/Codex/Cursor skill。 |
| [fireside-sprint1](ai-vibecoding-agents/fireside-sprint1.md) | Fireside 异步圆桌会议平台的 Sprint 1 闭环笔记(REST 建房 → WebSocket 广播 → EndRoom)。 |
| [i-have-adhd](ai-vibecoding-agents/i-have-adhd.md) | 让 AI coding agent 用 action-first / numbered / no-preamble 风格输出,适合 ADHD 读者。 |
| [img2threejs](ai-vibecoding-agents/img2threejs.md) | AI 看图后按 8 阶段写 Three.js 代码,产物是可继续编辑的 TS,不是网格。 |
| [impeccable](ai-vibecoding-agents/impeccable.md) | ⭐99,751 给 coding agent 的**设计词汇表**:24 个设计命令词 + **62 条确定性反模式检测规则**(无 LLM、无 API key),装进 20 种 harness(含 **Hermes 插件 `impeccable-design-hook`**)。Rust 引擎(17 crate)同一套规则编译成 wasm 跑进 Chrome 扩展 overlay。**一手实跑 `npx impeccable detect`**:手写 AI slop 页面 → 10 条独立问题全部命中零漏报。三处最值得抄:**① critique 的 A/B 双盲评审**(A 必须先于 B 进入父上下文,否则 LLM 被锚定;inline 跑必须打 DEGRADED 横幅)**② hook 两级分层**(编辑时只跑机械性"即时层",回合末 Stop 深扫跑全量并去重)**③ `undersized-ui-text` 堵死逃生口**("加到 DESIGN.md token 阶梯里只是洗白 token")。⚠️ 局限:审美规则必然有误报且分不清"刻意品牌选择"与"无脑默认";官网自己必须过自己的检测;hook 每次编辑 +5s;62 条是静态的而审美是动态的。 |
| [ipAsLogoSkill](ai-vibecoding-agents/ipAsLogoSkill.md) | 把"极简圆润 IP logo"设计语言写成 17KB SKILL 级硬约束,装到 Codex/Coze/Doubao/YouMind/Manus/Gemini Apps/Replit Agent 7 家,3 方向 × 2 变体 = 6 张候选(3 LL + 3 LR,三色封顶,永不降级 SVG)。5,867★ / MIT。 |
| [MiceInTheMuseum](ai-vibecoding-agents/MiceInTheMuseum.md) | Google Arts & Culture 的 Gemini 多模态 + Google AI Audio 实时音频导览实验(2024-11 上线),架构可平移到儿童讲解 / 景点导览。 |
| [mythicalManMonthVibeCoding](ai-vibecoding-agents/mythicalManMonthVibeCoding.md) | 《人月神话》在 vibe coding 时代还剩什么:解读 + 4 处商榷,指出文章漏掉第二系统效应与进度追踪幻觉,并把 Brooks 定律重新锚定到 agent 编排。 |
| [multiAccountUnifiedAuth](ai-vibecoding-agents/multiAccountUnifiedAuth.md) | 公众号《我是程序汪》2026-10-20《多账号统一登录(实现方案)》的全文沉淀。作者 jruing / dustyblog.cn;核心动作是把 `users` 与 `user_auth` 拆为两张表,使新增第三方登录的成本降到零。含核心数据表 SQL 块 + 4 阶段叙述 + 方法论备注。 |
| [bagidea-office](ai-vibecoding-agents/bagidea-office.md) | Claude Code 当引擎、脑子可换的桌面像素小人办公室:20 模型混搭 / agent 自发开会 / 自提案 plugin / 真·桌面壁纸模式 / WorkerW 监督 / 三层预算 / 5 套团队模板。228⭐,3 个月增长。 |
| [3dgs-substation-digital-twin](ai-vibecoding-agents/3dgs-substation-digital-twin.md) | 3DGS 在变电站数字孪生的深度分析(去除营销,技术原理 + 5 大真实优势 + 7 大不足 + 6 大工程挑战 + 成本估算)。 |
| [anthropicAiCodeReview](ai-vibecoding-agents/anthropicAiCodeReview.md) | 马克的工作坊解读 Anthropic《How the Claude Code team does code review》:**90% 代码由 AI 写**时如何审核 —— 重构为**七层自动防线** + 三个优化目标(评测集/降噪/收敛)。**用全新 context 的 agent 审 diff**、**后几轮只审新 diff**(git blame 实测 59% 是老代码)、**一轮过审 65%→78% / PR 翻倍而回滚降 40%+**。⚠️ 原文 6 项视频未讲 + 数据为单点无对照。**+ §十 评论区精选**(17 条全量 / 4 条建设性讨论:质疑指标本身 · AI reviewer 永不收手 · 调参类比)。 |
| [aiSoftwareFactory](ai-vibecoding-agents/aiSoftwareFactory.md) | ⭐ 软件工厂方法论的一手拆解(18 分钟中文综述 → **回到 3 场英文演讲 + 2 份官方逐字稿 + 4 篇一手材料**逐条核验)。**核心命题**:瓶颈从来不是生成而是**验证**;人在工厂里的位置不是"出货门盖章"而是**设计生产线、决定闸门位置**。⭐ Osmani 三层术语 **loop→harness→factory** + **back pressure 法则**("只能给 loop 你能便宜可靠验证的那么多自主权")+ **comprehension debt 理解债**;⭐ Horthy 的 **RL 奖励函数里没有"可维护性"这一项**(烂架构的代价以月/年计,reward signal 跨不过时间差)+ **四层前置决定**(产品/系统架构/**程序设计——最被忽略**/垂直切片,30 分钟规划省几小时审查)+ **"你没有太多 PR,你有太多坏 PR"**;⭐ 四座真实工厂逐个拆:**Uber Minion**(5,000 工程师/月 15% PR · green lane 约 100 项目 · floating/verified main 双分支 · 审查给置信度被骂→改给严重性 · 工厂给自己开问题单)/ **Factory Workstreams**(6 工作流 · **只开 2 个 PR** 的铁律来自"CI 团队叫我别再空转审查机器人" · **10 万行 Go→TS** · ⭐ **`useEffect` lint 禁令 = 人可以强势而不付速度代价** · PR 讨论自动生成 Oxlint 规则)/ **Warp Open Factory Spec**(MIT · 工厂即代码 · 22 座示例 · **"无关留言/标签/机器人都不算核准"**)/ **StrongDM 关灯工厂**(两条铁律 · **scenario 当 holdout set** · satisfaction 取代布尔通过 · **Digital Twin Universe** 分身 Okta/Jira/Slack · $1,000/天=**$20,000/月/人**)。⚠️ 一手核验 3 处:视频说 SWE-bench **实为 SWE-bench Multilingual** / **视频完全没提 Faros AI 报告**(31.3% PR 跳过审查)/ 视频没给 Osmani 的 back pressure 与 **agent 耐受步数 3–10 步、超 20 步丢主线**;⭐ ASR 把 "Dan Shapiro" 听成 "Dentsu Bureau",**视频反而是对的**。评论区仅 2 条,唯一实质评论(@AlexC_2026)击中全部演讲都没讲的层:**"所有工厂都要有明确的规格"——老板一言堂的公司,最强的模型也救不了**。 |
- [armorpaint-tech-selection](armorpaint-tech-selection.md) — ArmorPaint 开源 PBR 纹理绘制工具(给初级前端 + PM 的技术选型参考,12 节,含 9 年时间线 / 5 大方案对比 / 6 大限制 / 借鉴到自己的项目)
| [lobeHub](ai-vibecoding-agents/lobeHub.md) | 把零散 LLM Agent 统一纳管的"首席 Agent 运营官"产品(招聘/排班/IM 网关)。 |
| [logue](ai-vibecoding-agents/logue.md) | macOS 端完全本地(Apple Silicon MLX)的 AI 会议笔记 + 写作助手。 |
| [mattpocock-skills](ai-vibecoding-agents/mattpocock-skills.md) | Matt Pocock 从 `.agents/` 开源的 Real Engineering skills,2×2 分类。 |
| [mattpocock-skills-1-3](ai-vibecoding-agents/mattpocock-skills-1-3.md) | v1.3 把五步补成闭环七步:新增 `implement-spec`(task graph + frontier 并行,含 5 个实测坑)/ `pr`(Summary+Evidence+Merge Danger 三段式)/ `retro`(改环境不改代码)。一手核验 7 处,**视频漏报 `resolving-merge-conflicts` 被删 + `CONTEXT.md` 全线改名 `GLOSSARY.md` 两项破坏性变更**;`pr` 的视觉菜单实测抄自 Dex Horthy 的 `show-me`。294,790★ / MIT / v1.3.1。 |
| [homeRepoPattern](ai-vibecoding-agents/homeRepoPattern.md) | Matt Pocock 的 **Home Repo 模式**:把「agent 的启动目录」收敛成一个仓 —— skills + AGENTS.md + 共享文档放一处,AGENTS.md 只放指向其他仓的**导航指针**。**成本模型是精华**:指针 1 行 vs 内联 2,000 token runbook,后者每 session 都付钱;context 成本是**双重的** —— 除 input token 还吃**注意力预算**,「agent 忽略了你知道它 context 里有」的规则 = 被稀释的征兆。官方 setup prompt 四步(清点仓→清点物料分四桶→敲定方案→执行)全程**「批准前只读」**。**本机实测**:13 个 skill 分类在 default/general 两处重复、**2 个已实际漂移**(grounded-citations、hermes-agent);4 个仓**公私混用**(iswiki/pv-intel 公开 + power-trading-vpp/reader 私有)正是该模式的目标场景。⚠️ 三个存疑点:多 profile 下 skills 如何共享官方没讲 /「能开所有仓 issue」与「不动 secrets」有张力 /「20 个仓」阈值来源不明。 |
| [modernWebGuidance](ai-vibecoding-agents/modernWebGuidance.md) | **Google Chrome 团队官方 skill**(Chrome + Edge + Firefox + MDN 共同维护):把「现代 Web 平台怎么写」做成可检索知识库,给 coding agent 用 —— 让 agent 别再手搓 focus trap / `::-webkit-scrollbar` / 手写深色模式,而是用 `<dialog>` / `scrollbar-color` / `color-scheme`。**209 条指南**(中位 7.6KB ≈ 1.9k token),skill 本体仅 9.8KB(按需 retrieve,不塞 1.9MB 进上下文)。官方 evals:Claude Code **57%→88%**、Codex 54%→82%、Antigravity 58%→94%(双向校准:黄金解 100% 过 / 未改基线 100% 挂)。⭐ **官方「Top 10 things AI gets wrong」逐条拆解**(无障碍 3 / 体验 3 / 性能 2 / 安全 2),其中「**模型不主动加 CSP**」「用 `display:none` 而非 `content-visibility:hidden` 销毁渲染缓存」「`scroll-behavior:smooth` 无条件设」等最具体。⚠️ 遥测默认开(发搜索词到 Google,`DISABLE_TELEMETRY=1` 可关);legacy-scan **只覆盖 ~18%**(官方 JSON 自承);第三方实测搜索召回不稳(1.0.1 已部分修复)且**引导后代码反而更长**;SEO 覆盖≈0。 |
| [GregIsenbergAiAgent](ai-vibecoding-agents/GregIsenbergAiAgent.md) | Greg Isenberg AI Agent 实战指南:把脑子里的东西写成文件,构建七层工作系统(任务交代/记忆/上下文/技能/评测/品味/并行自动化),让 AI 每次干活前都能读到你的背景、标准、流程和踩过的坑。视频 20:43,13 条评论。 |
| [OpenKimiPPTSkill](ai-vibecoding-agents/OpenKimiPPTSkill.md) | 逆向 Moonshot Kimi Slides 的非官方 PPT 创作 skill,生成可继续编辑的 PPTD 项目。 |
| [openclaw-awd-arena](ai-vibecoding-agents/openclaw-awd-arena.md) | Docker 编排的 LLM Agent 攻防对抗平台,容器隔离网络里多 agent 互打 + 实时计分大屏。 |
| [openclaw-yolo-inspection](ai-vibecoding-agents/openclaw-yolo-inspection.md) | 把 YOLO 缺陷检测接进 agent 自动化的完整方法论:延迟预算决定 agent 落在哪一段 + 四步法(先训模型再封 skill)+ 五级递进阶梯(日报→预警→趋势→评分→归档)+ 低代码配置法 + 声明式评分规则。⚠️ 接口层 6 处必须重写(没有 `skill.json` / 没有 `tasks/*.yaml` workflow DSL / `@openclaw/wecom-bot` npm 404 / 配置 key 是 `channels.wecom.botId` / `openclaw wecom` 子命令不存在),另实测 `openclaw automations` 与 `openclaw lobster` 在本机 2026.3.28 是 unknown command。 |
| [openopc](ai-vibecoding-agents/openopc.md) | HKUDS 开源的"个人 AI 原生公司"模拟器,Phaser 像素办公室可视化 AI 员工。 |
| [openviking](ai-vibecoding-agents/openviking.md) | ⭐39,514 火山引擎的 Agent 上下文数据库:`viking://` 虚拟文件系统 + L0/L1/L2 三层渐进加载 + 会话提交抽长期记忆。⚠️ AGPL-3.0 主仓(CLI/examples Apache 2.0、Hermes 插件 MIT);v0.5.0 破坏性变更(peer 改用 git origin、WM 默认关闭);**Hermes 是官方 Built-in 集成**,LoCoMo 记忆 33.38% → 82.86%。 |
| [paperclip](ai-vibecoding-agents/paperclip.md) | 92,766⭐ 的 agent 公司级控制平面:org chart + 原子任务 checkout + 预算硬停 + 审批门 + 审计日志,**内置 Hermes adapter**(`hermes_local` / `hermes_gateway`)。 |
| [patentDisclosureSkill](ai-vibecoding-agents/patentDisclosureSkill.md) | ⭐11,836 的「中国专利.skill」:9 个子 skill 覆盖交底书 / 申请四件套 / 解读 / 专利地图 / 对照表 / 审查答复 / 政策简报,**根 SKILL.md 只做路由(86 行)**。三个可抄设计:「须点名」硬门禁 / prompt 目录=状态机(max_rounds=3)+ 42 个 YAML Schema gate / 机读前缀 + 退出码协议。⚠️ 无 tag、无 CI、5 个工具有意存 3 份副本(~190 KB 重复)、只覆盖 CNIPA。 |
| [pixelFanAiVerification](ai-vibecoding-agents/pixelFanAiVerification.md) | 像素范《AI 越来越会做,为什么会验收的人更重要?》**全文转写 + 弹幕/评论逐条深读**(10 章 / 35KB)。核心概念 **可衡量性鸿沟**:生成成本趋零、验证成本不同步下降 → AI 替代「结果可衡量」的工作而非低技能工作 → 稀缺从生产转向验证。含**论证链重建**(最脆弱一环:依赖「AI 需要人定义偏好」前提而评论区无人回应)+ **三层技能树** + **主张 vs 反馈对照表**(共识在能力天花板,分歧在「这天花板会不会消失」)。⚠️ 自陈样本局限:弹幕仅 7 条、论文未核原文、UP 主是培训从业者有选择偏差。 |
| [paseo](ai-vibecoding-agents/paseo.md) | 跨平台多 agent 编排器,统一管理 Claude Code / Codex / Copilot / OpenCode / Pi。 |
| [ponytail](ai-vibecoding-agents/ponytail.md) | 给 AI coding agent 注入"老员工 + YAGNI"人格的跨 13 平台 skill 集。 |
| [redisAIAgentStack](ai-vibecoding-agents/redisAIAgentStack.md) | Redis 8 把 Vector Set + 向量检索 + Agent Memory + 语义缓存收进一个内核。一手核验推翻公众号原文 3 处代码错误 + 2 处版本号;⚠️ 8.0 起 tri-license RSALv2/SSPLv1/AGPLv3,Iris 是托管服务本地拿不到。 |
| [rea](ai-vibecoding-agents/rea.md) | 20,918⭐ 的逆向 MCP:106+ 工具封装 Hopper/Ghidra/IDA,强制每条结论挂 Evidence ID 并记录 unknowns。 |
| [reaVideoReview](ai-vibecoding-agents/reaVideoReview.md)
| [cicdVideoReview](ai-vibecoding-agents/cicdVideoReview.md)
| [all-code-is-slop-except-mine](ai-vibecoding-agents/all-code-is-slop-except-mine.md) | Lauren Tan《All Code Is Slop (Except Mine)》演讲的一手拆解(官方 en-orig 字幕 924 cue→2,902 词)+ **742 条评论**(394 顶层/348 楼中楼)交叉核验。⭐ 核心是**倒金字塔**(代码库+静态分析→运行时/形式化验证→文字规则规则,越底层越确定越便宜)与那句原则:**每纠正 agent 一次就变成一个确定性检查,否则从根上改 API 让错误无法被表达**。⭐ **注释是负债**(团队 65,824→1,227 条;注释是 agent 的逃避舱且不可执行);代码库是 agent 最大输入 → **做工程师像做园丁**(workaround 会被下一个 agent 当既有范式照抄)。⚠️ 一手核验 7 处:官方逐字稿给出字幕没有的硬数据(PR 68→3,127 个人/809→10,926 团队/注释 65,824→1,227/lint 7→167/timer 9/9→10/17 达 183 个)+ ⭐**官方自承「0.5% revert 率只统计回滚,后续 PR 修掉的 bug 不计入」**+ pstack 66 个 skill 全公开(方法论目录,含 no-comments/statechart)+ **Dune 未公开**+ SpaceXSI 实为 x.ai 组织名非 SpaceX + Bombadil 是 Antithesis 开源 + poteto 确在 React Compiler core team。⭐ 评论区四问未答:PR 数≠价值/agent 自审的自证循环/agent 生成的 API 会「accrete into a ball of mud」/你还理解这个系统吗;「verified slop」梗 1,100 赞成为最高赞。 | | Gary Chen《给 Vibe Coder 的 CI/CD 教学》14 分钟视频的一手字幕拆解(官方繁体 zh-TW 轨 373 cue→220 段)+ 9 条评论交叉核验。⭐最有价值的是最后 1 分钟的**两层防线模型**:底层 CI/CD 拦「事先定义好的问题」,上层用独立 AI 实机操作产品+录证据补齐真实世界的意外。⚠️ 一手核验 5 处:视频 2:37 说前作用 Render **但前作主演示平台是 Vercel**(Render 仅出现 2 次且都在推荐列表,评论恰好问中此点且作者未回)/ 两个 CI 健检 Prompt **不在公开页而在 Skool 付费墙后** / pstack 仓库与 create-verification-skill 原文已核实("Never weaken the journey to make it pass" 可直接抄进我们的验收规则)/ MiniMax 官方博客独立印证 Lauren Tan 的 verification skill 与「另一方复核」机制 / pstack 的 PR 吞吐量数字是自报。9 条评论无一条触及技术命题 —— 认知到行动的转化率才是真正瓶颈。 | | Gary Chen《REA 到底在紅什麼？》13 分钟视频的一手字幕拆解(372 段官方 zh-TW 字幕全提取)+ 22 条评论交叉核验,补 [rea](ai-vibecoding-agents/rea.md) 缺的爆红原因/使用手感/边界认知。最硬一段是 0:51「门槛不在工具在编译丢信息」;可迁移的是 8:22「参考物消灭猜测空间」。⚠️ 一手核验 5 处(省略 Hopper 授权门槛 / 作者自承不确定复刻是否真成功 / 最强对照实验未给来源 / 全片未提法律边界 / 未提 skill 版本不同步的坑)。 |
| [remix-reference-video-prompt](ai-vibecoding-agents/remix-reference-video-prompt.md) | SKILL.md 级 prompt skill,按参考视频拆解运镜 + 生成结构化视频提示词。 |
| [reverse-skill](ai-vibecoding-agents/reverse-skill.md) | AI Agent 的安全/逆向/渗透任务路由,857 文件 / 55 skill 模块 / R0-R39 路由。 |
| [semantica](ai-vibecoding-agents/semantica.md) | ⭐13,856 的图原生 AI 可解释基础设施:决策变一等可查询对象 + W3C PROV-O 溯源 + Rete/Datalog/SPARQL 确定性推理,面向金融医疗法律合规。⚠️ 实测推翻 README 4 处(advanced_analytics 裸装即崩 / trace 只对下游有效 / 语义检索喂关键词无结果 / 规则门禁缺字段返假阴性),且 bus factor = 1。 |
| [teamai-cli](ai-vibecoding-agents/teamai-cli.md) | 腾讯开源的 Git-native 团队 AI 工具 CLI,push/MR/pull 同步 skill 给各 agent。 |
| [awesome-agent-skills](ai-vibecoding-agents/awesome-agent-skills.md) | VoltAgent 维护的 1497+ agent skill 官方合集索引,70+ 真实工程团队出品,适配 8 个 AI 编程工具。 |
| [awesome-design-md](ai-vibecoding-agents/awesome-design-md.md) | VoltAgent 维护的 74 份大厂设计系统 `DESIGN.md` 单文件合集(Google Stitch 2026-04-21 开源 spec); Stripe / Linear / Claude / Vercel 的色板/字体/组件/Do's-and-Don'ts 写进 YAML+md,丢项目根目录 AI 写 UI 就有据可依。⚠️ README 说"含 preview.html"但实测仓内不存在,真预览在 getdesign.md 站。120,017★ / MIT / 313 issues。 |
| [awesomeOpus55Videos](ai-vibecoding-agents/awesomeOpus55Videos.md) | 476 位创作者用 Claude Opus 5.5「让 AI 把动画写成代码」产出的 513 条爆款视频 + prompt 语料库,MIT;一手统计 motion 占 62% / Canvas 是地基 / prompt 中位仅 180 字 / 近一半标记为残缺。 |
| [CnDemSkill](ai-vibecoding-agents/CnDemSkill.md) | 「说个地名就下载中国 30 米 DEM」的 WorkBuddy skill 拆解 + 一手核验:GLO-30 免 Key 桶实测、TIFF 头逐标签解析,并推翻原文 2 处技术错误(multi-polygon bug 真实根因是 `_full` 端点选错、GCJ-02 纠偏存疑)。 |
| [wake](ai-vibecoding-agents/wake.md) | Mac 上 Rust+GPUI 写的 multi-agent 会话档案馆,统一浏览本地历史。 |

---

## 🛠️ [ops-cybersec-dba/](ops-cybersec-dba/) — Ops / Cybersec / DBA / 监控(39)

| 文档 | 一句话 |
|---|---|
| [anthropic-cybersecurity-skills](ops-cybersec-dba/anthropic-cybersecurity-skills.md) | 817 个结构化网络安全技能 + 6 框架映射,让 AI agent 像资深安全分析师工作。 |
| [minerSelfCheck](ops-cybersec-dba/minerSelfCheck.md) | 公众号《你的服务器被挖矿了吗?5 分钟自查》实战拆解:**FakeSvc 挖矿组织**感染 16,054 台(SSH 弱口令爆破 → 伪装进程 → 计划任务持久化 → 门罗币矿机 → 跳板爆破同网段)。**七项自查 + 处置五步(取证→断持久化→封出口→收兵→换锁,顺序不能反)**。⚠️ **原文脚本有 15 处崩溃 bug,已修复并实跑 7/7 通过**。 |
| [codex-security](ops-cybersec-dba/codex-security.md) | OpenAI 开源的 `@openai/codex-security`,自动验证漏洞,不报误报。 |
| [curlImpersonate](ops-cybersec-dba/curlImpersonate.md) | 伪装浏览器 TLS + HTTP/2 指纹的 curl 补丁版,**本机实测装完跑通并抓了三组指纹对比**(系统 curl / Chrome 116 / Safari 15.5 的 ja3 + ja4 全不同,GREASE 每次连接随机但 ja4 稳定)。含:`tls_permute_extensions` 导致的自校验陷阱(比对 extension 顺序会误判)、macOS Firefox 版因 `libnsspem` 缺失不可用、指纹停在 2023 年 Chrome 116 的时效性风险,以及授权测试使用边界。 |
| [cve-2026-91403-emudhra-java-truststore](ops-cybersec-dba/cve-2026-91403-emudhra-java-truststore.md) | eMudhra 8 个中间 CA 弱私钥(CVSS 9.1):本机 Java 8 / JDK 17 信任库体检 + 14 个官方测试端点实测矩阵 + 「只封中间 CA 不动根」的手工兜底。 |
| [disable-ipv6-multi-kernel](ops-cybersec-dba/disable-ipv6-multi-kernel.md) | 多内核 Linux 引导菜单批量加 `ipv6.disable=1` 的完整 SOP。 |
| [dockerDiskSpaceSOP](ops-cybersec-dba/dockerDiskSpaceSOP.md) | Docker 磁盘满四阶段 SOP:只读定位 → 分层清理 → 阈值兜底 → 复发预防。含 `buildx du` 共享存储语义、`--filter` 9 个 key、daemon.json `=` vs buildkitd.toml `==`、Mac 稀疏文件陷阱(实测实际 24.8G / 表观 1224G)。 |
| [DockerRemoteApiUnauthorizedTakeover](ops-cybersec-dba/DockerRemoteApiUnauthorizedTakeover.md) | Docker Remote API 2375 未授权接管排查：攻击链（端口暴露 → 特权容器挂载宿主根目录写 SSH 公钥 → 挖矿容器常驻）、三步排查（ss/ps/cat authorized_keys/docker ps）、处置（清理容器+公钥、关闭 2375、宿主复核）、加固建议。TeamTNT 家族头号入口。 |
| [kylinV10DisableIPv6](ops-cybersec-dba/kylinV10DisableIPv6.md) | 麒麟 V10 ARM 版通过 GRUB 内核参数彻底关闭 IPv6 的 5 步操作流程。 |
| [K8sHostsEndpointsFailure](ops-cybersec-dba/K8sHostsEndpointsFailure.md) | K8s「控制面全绿、业务全挂」事故复盘 + **K8s 小白概念补课**(架构图 / 名词表 / Service 转发链路 / 控制循环)。根因链:节点集体重启 → cloud-init `update_etc_hosts` 重写 `/etc/hosts` → endpoint slice controller 状态未恢复 → EndpointSlice 停在旧 Pod IP → kube-proxy 指向死 Pod。**⚠️ 一手核验纠正原文 7 处偏差**(最重要两条:`manage_etc_hosts` 官方默认是 `false` 不是"出厂预置 true";**Endpoints 自 v1.33 已弃用**,真实数据源是 EndpointSlice;§五的 metrics 日志是 metrics-server 而非 apiserver 在请求 kubelet)。含静态 Pod 目录禁放备份的官方警告 + 控制器工作计数量化「假活」的排查法。 |
| [linux-permission-debug](ops-cybersec-dba/linux-permission-debug.md) | `chmod 777` 成功但服务仍 Permission denied 的 6 层访问链调试。 |
| [lvmPartitionedFilter](ops-cybersec-dba/lvmPartitionedFilter.md) | `pvcreate /dev/vdb` 报 `excluded by a filter` 的源码级真因:内置 `partitioned` filter,改 `lvm.conf` 绕不过(无开关)。含「有分区表且至少一个分区被定义」的判定条件逐行拆解、`deferred` 两阶段过滤机制、**2.03.14 与 main 的 GPT 判定差异(老版零 GPT 逻辑、只看 PMBR)**、`wipefs` 只擦主头漏备份头,以及 DeepSeek 对话里 5 处错判纠正。 |
| [frpc-desktop](ops-cybersec-dba/frpc-desktop.md) | FRP 内网穿透跨平台桌面客户端(Electron + Vue 3),可视化配 frpc 代理,6,875⭐ 头部项目。 |
| [bash-reference-manual](ops-cybersec-dba/bash-reference-manual.md) | Bash Reference Manual 完整学习(10 章 + 4 附录,含 8 大展开 / 13 类重定向 / 80+ 内建命令 / 12 大陷阱 / 5 大最佳实践)。 |
| [blackBoxPentestPlaybook](ops-cybersec-dba/blackBoxPentestPlaybook.md) | 黑盒渗透测试完整打法(已脱敏):JS chunk 迭代收敛提取 → 应用层加密复现 → 未授权矩阵探测 → **双账号 diff 四维度 + 三层越权分离** → 四项专项 → 未成立项归档。附防守方 12 条自查清单。 |
| [macosClamshellSleepDrain](ops-cybersec-dba/macosClamshellSleepDrain.md) | MacBook 合盖不睡/夜间耗电定位 SOP:根因是 **`proximitywake` 开启后 ALS 接近感应在睡眠中被启用,powerd 持有 `InternalPreventSleep` 长达 13h04m** 把机器钉在浅睡眠;叠加 **`capacity >= highstandbythreshold` → 走 `standbydelayhigh`(默认 24h)分支**,高电量反而卡在浅睡眠。反直觉点:电量越高,standby 延迟越长。含 `chooseStandbyDelay` 决策读取法、ASL 按天轮转 / unified log 时间窗漂移等坑,以及第三方常驻软件(ToDesk)彻底卸载 8 项验证清单。本机实测 MacBookPro15,2:整夜耗电 **75% → 0% 修复为 100% → 98%(11h 掉 2%)**。 |
| [netdata](ops-cybersec-dba/netdata.md) | 开箱即用的 per-second 实时监控平台,自带 ML 异常检测 + 告警。 |
| [opsTroubleshootingDiskGhost](ops-cybersec-dba/opsTroubleshootingDiskGhost.md) | df 说满、du 说没满 ——「幽灵空间」排查(fd 还指向的 inode)。 |
| [opsTroubleshootingInodeExhaustion](ops-cybersec-dba/opsTroubleshootingInodeExhaustion.md) | 「磁盘有空间却报 No space」的 inode 耗尽排查。⭐**XFS 动态分配 inode、总数会漂移**(Red Hat KB 官方实例:5700 万↔23 亿),照搬 ext4 的"重格式化"结论会做错决策 —— 排查先 `df -T` 确认 fs 类型。含 ext4 inode_ratio=16384 核实、`Free inodes:` 字段名纠正、Prometheus 指标名是 `files` 非 `inodes`、`du --inodes` 替代慢 `find|wc -l`、告警应贴 100% 并配单目录文件数早发信号。**本机 APFS `ifree` 13.96 亿 → 本机不会 inode 耗尽**。 |
| [opsTroubleshootingOOMCgroup](ops-cybersec-dba/opsTroubleshootingOOMCgroup.md) | free 还有 8G 但 OOM 杀进程 —— cgroup 账本思维排查。 |
| [opsTroubleshootingOOMSILogless](ops-cybersec-dba/opsTroubleshootingOOMSILogless.md) | 进程被 OOM Killer 杀了,应用日志里却什么都没留 ——「三本账」排查法。SIGKILL 由 `do_send_sig_info()` 从内核态硬送,应用连遗言都写不了;证据在 dmesg / journalctl -k / systemd 三层。一手核验 `mm/oom_kill.c`(master + **v4.19 双版本**) + systemd NEWS + rsyslog 源码,补 5 处原文缺失(**journald `Storage=auto` 默认 v259 才改 persistent**、`--grep` 需 ≥237、imjournal 默认 600s/20000 条、`status=9` ≠ 退出码 9、**137 只说明被 SIGKILL 不代表 OOM**)。**§三·五 麒麟 V10 SP3 专项**:4.19 日志格式无 `UID`/`oom_score_adj`、`memory.peak`(v5.19+)/`events.local`(v5.10+)不存在、`OOMPolicy=` 需 systemd 243,附可直接跑的排查脚本。 |
| [opsTroubleshootingSanfine521](ops-cybersec-dba/opsTroubleshootingSanfine521.md) | Cloudflare 521 排查 ——「接受 TCP 连接却零字节返回」= 源站实例层停机指纹。含四层定位法(代理后 DNS 查不到回源 IP)。**初判「高防到期」已被后续证伪,真实根因是实例系统损坏需重装** —— 多个成因共享同一网络指纹,客户端探测定不了案,必须上云控制台。 |
| [opsTroubleshootingStealTime](ops-cybersec-dba/opsTroubleshootingStealTime.md) | 云上 CPU 30% 却卡:steal time 排查三板斧 + 工单取证话术。 |
| [opsTroubleshootingTCPPortExhaustion](ops-cybersec-dba/opsTroubleshootingTCPPortExhaustion.md) | 调大 ulimit 反而雪崩:出站 TCP 端口耗尽 `EADDRNOTAVAIL` 三层修复 + 自查清单。 |
| [overseas-youtube-security-channels](ops-cybersec-dba/overseas-youtube-security-channels.md) | 8 个海外网络安全 YouTube 频道,覆盖入门到高级研究的完整自学路径。 |
| [performanceTriage](ops-cybersec-dba/performanceTriage.md) | 性能告警 70% 是假象,基于"快照 vs 趋势 / 用户态 vs 内核态"的四维定位骨架。 |
| [qoder-security](ops-cybersec-dba/qoder-security.md) | 阿里 Qoder 平台内嵌的 AI 安全工程师,IDE/CLI 原生三阶段扫描(L1/L2/L3)。 |
| [recovery-sop](ops-cybersec-dba/recovery-sop.md) | 误删 MySQL/文件/RAID/PVC 等场景的通用恢复 SOP。 |
| [s7-monitor](ops-cybersec-dba/s7-monitor.md) | 西门子 S7 PLC 设备监测预警上位机(.NET 10 / WinForms,MIT,⭐0):9 设备 × 4 参数、越限报警、SQLite WAL 单文件落库、操作审计 6 模块。含三条可搬走的工程模式:**重连必须真实读取探活、不能信 `plc.IsConnected`**(S7.Net 本地标志位不探链路,掉线仍返 true,导致界面看不出断过线)、边沿即时 + 持续降频落库、崩溃重启重建基线防孤儿报警。⚠️ 一手核验推翻 README 2 处(承诺的离线 nupkg 与 `Database/` 脚本目录均不存在,私有包 `Zhaoxi.CustControls` 不在 nuget.org → 开箱编不过);仅 1 个 commit、无 CI 无测试。 |
| [strix](ops-cybersec-dba/strix.md)
| [llmCodeAuditMethodology](ops-cybersec-dba/llmCodeAuditMethodology.md)
| [AgenticAttackDetections](ops-cybersec-dba/AgenticAttackDetections.md) | ⭐ 把「合法 AI Agent 改成攻击控制台」拆成 **1,827 条规则 / 124 个 ATT&CK 技术**的开源检测集(ThreatDefence `agentic-attack-detections`,MIT,93 commit,82 个框架目录)。⭐ **一手核验纠正文章 8 条**(最重要:文章贴的 `join kind=inner` KQL **仓库里不存在**,且与上游「auto-approve flag 不是过滤器、攻击工具才是信号」的设计相反 —— 文章把两个文件缝在了一起)。含 `frameworks/`(框架特征)+ `behaviors/`(跨框架 Agent 行为)+ `general/`(非 Agent 入侵动作)三层分工、1,838 条指标、8,531 条暴露控制台快照、1827 规则 ATT&CK 覆盖矩阵、Sigma→Sentinel/Defender/Splunk/Elastic/WAF/STIX 全格式。⚠️ **README 数字普遍过期**(指标 580 vs 实测 1838;ARTEX Suricata 46 vs 实测 88)—— 11 天发 11 个 release,以 `tools/` 生成物与 `docs/attack-coverage.md` 为准;全部规则**无一条在真实入侵上验证过**。**跟我们自己的机器直接相关**:这台机器跑着 5 个 Hermes profile,已按上游 6 个检测点做完只读自查(**HIT=0**),并实测出 **3 处必然误报**(godmode 越狱字符串命中 21 个文件 / SOUL.md 文件事件 / `/.hermes/` 进程命令行 —— 上游 YARA 规则注释自己承认 "matches by design")。附可跑自查脚本 + 实跑输出。 |
| [aiPentestHarnessesComparison](ops-cybersec-dba/aiPentestHarnessesComparison.md) | ⭐ **威胁情报视角**的 Cairn / ARTEX / PentAGI 三框架对比(华盟信安译 RST Labs 英文原文,2026-11-02 数据)—— 揭示**三个开源 AI 渗透框架已被国家级行为体与黑产实际部署在入侵链上**:微软披露 Storm-0940 用 ARTEX 打 2250+ 租户、**3 小时内拿到云上高权限**;CrowdStrike 的 VAPOR PANDA 用 ARTEX 打 200+ 机构;VULONE 记录中国关联牟利操作者用 Cairn 跑 66 个政府项目、烧 367 亿 token;NorForge 记录**劫持暴露的 Cairn 面板偷走 API key 和 SSH key**。⭐ 实测 **1341 个控制台裸奔在公网**(Cairn 56 / ARTEX 834 / PentAGI 459)。核心洞见:**双用途是默认设定**、**暴露的控制台本身就是目标**、**指纹不能只靠标题**(`title:"Cairn"` 返 407 台只有 56 台是真)+ **行为特征比静态标记耐用**(机器节奏 2–25s / 自我纠错 payload / 定长 1800 字节外传)。⚠️ 一手核验:事实已部分过时(BaaRai/ARTEX 8 天从 320★→**17,584★**、两个镜像已 404、ARTEX 原仓确已隐藏、Cairn 实为 **AGPL-3.0** 且**停更 2.5 个月**);⭐ 额外发现 **PentAGI 官方 compose 默认绑 127.0.0.1**(那 459 个暴露非官方默认)+ 作者**故意不公开持久指纹字符串**;⚠️ VT 声誉数据被原文自己证伪(检出数跟踪托管环境而非工具,零分≠安全)。 | | 公众号《从碰运气到体系化——如何让 LLM 尽可能找全漏洞？》方法论拆解 + **与作者自己 7 月一手方法论的对照**。核心是**双向搜索**:反向追踪(危险操作→入口,适合有 Sink 的) + 正向推演(入口→业务效果,适合**无固定 Sink** 的越权/金额覆盖/令牌重放/状态绕过);配套漏洞分类体系(能力坐标系/运行路由/评测切片)+ 分层 Skill 组合(公共方法+大类方法+小类差异,编排层按需组合)+ 发现求全/验证求真分离。⚠️ 一手核验:一手源 `purpleroc/llm_code_audit` ★17/**仅 3 个 commit**(最后推送 2026-07-20)且 **README 15 条链接有 3 条失效**(`schemas/` 整个目录不存在)—— **文章描述的系统未开源**,只能核方法论。⭐ 最硬发现:作者 7 月 V2 §2.5 **明确「反驳」过本文核心主张之一**(发现/验证分离不能自动制造认知独立性),而 V2 §0 的北极星「不是让 AI 尽可能多报漏洞」与本文标题正相反 —— 引用时不宜称其为「当前最佳实践」。V2 另提供文章没有的硬框架:**证据阶梯 E0–E5**(证据等级与业务严重度正交)/事实-推理-决策三平面(推理平面无生产权限)/评测样本量(precision 80% 半宽 5% → **246 条**)/三道上线关口/净安全收益决策函数。 |
| [pentagi](ops-cybersec-dba/pentagi.md) | 开源自托管多智能体渗透测试平台(Go + React,34,520⭐,MIT **+ 附加 EULA**)。20+ 专业工具沙箱、pgvector 记忆 + Neo4j 图谱、10+ LLM provider(含 DeepSeek/GLM/Kimi/Qwen/MiniMax)。⭐官方主动划能力边界(**不是 BAS 产品**);GitHub Discussion #217 官方**认账误报率 10-30%、缺乏端到端利用验证**。⚠️**habr 独立实测:296 个发现里 42 CRITICAL+50 HIGH 共 92 个高危无一可利用**(部分 PoC 是模板粘贴的他人 CVE),且**agent 发现网段属他方后仍继续扫描,须人工叫停**。另:`admin@pentagi.com`/`admin` 默认口令、`.env` 里 10 个弱默认口令、`DOCKER_NET_ADMIN=true` 默认开启、**Docker Hub 镜像滞后源码约 6 周**。 |
| [airecon](ops-cybersec-dba/airecon.md) | 零 API Key 的本地化自主渗透侦察 agent(Python 3.12+,1,095⭐,MIT):**本地 Ollama/任意 OpenAI 兼容网关 + Kali Docker 沙箱 + Textual TUI**,目标情报与工具输出可**完全不出本机**。⭐**七层反幻觉机制**(幻觉短语黑名单 / 工具调用 schema 校验 / **无证据报告直接拒收** / 字段级规则 / CVSS 分级 / **只学已验证的** / 工作区 scope 隔离)+ 本地 **1.09M 条**安全知识库 FTS5 + 实测 **141 个** skill 文件。⚠️**install.sh 硬编码 `/usr/bin/python3`,macOS 会选到 3.9 直接退出**(已给绕过方法);**GitHub Releases 停更 7 个月、无 PyPI 包**;README 的 skill 数(57)已过时。第三方独立实测**基本缺失**(多为新闻稿转述)。 | | 开源 AI 渗透测试 Agent 集群,动态挖漏洞 + PoC 验证,不是静态扫描器。 |
| [tier-1-housekeeping](ops-cybersec-dba/tier-1-housekeeping.md) | Fireside Sprint 1.6 Tier 1 housekeeping,只收 outstanding 小修,不做大块。 |
| [wafKnowledgeBase](ops-cybersec-dba/wafKnowledgeBase.md) | WAF 拦截的攻击行为分类知识库(SQL 注入 / XSS / 命令注入 等)。 |
| [newPowerSystemSecurity](ops-cybersec-dba/newPowerSystemSecurity.md) | 中科院院刊《新型电力系统的安全风险、关键问题与应对策略》(中国工程科学 2026, 28(5): 12-21)深度解析:五维风险→三大体系→8 关键问题→对策。⭐三个真洞见(**装机≠可信出力**,3 亿 kW 晚峰只顶 <1 亿 kW / **储能兜底是负反馈**,缺口越大越充不进电 / **电网"空心化"**=送端受端双向失支撑)。⚠️ **一手核验 12 条**:核心量化锚点 6 条精确吻合(负荷/特高压/分布式光伏/APT),**4 条有出入或夸大**(伊比利亚停电归因与 ENTSO-E 官方结论相反——真因是过电压保护动作不是热浪 / Moss Landing **单位错**(300 MW/1200 MWh 非 MW·h)+疏散 1200-1500 人非"超 2000"+起火原因官方仍未定论 / 台风麦德姆 **14 级**非 10~12 级 / 柔直均压电阻"卡脖子"存疑,换流阀本体已国产化)。⚠️ 四个结构性弱点:8 问题**无排序**、成本反复提但**不讲谁付钱**、作者全是系统内机构=**运营方视角**(供应链风险被归因于外部而非自己扛)、分布式侧只写风险源不写资源(湖北已实现万户级柔性同调,10461 户成功率 97%+)。+ §六 跟我们的关系:论文 C 体系=用户上位机产品**未来的合规压力表**(工控协议加固→`plc.IsConnected` 不可信 / 云边端→单机上位机攻击面最大)。 |
| [emqxPvMigration](ops-cybersec-dba/emqxPvMigration.md) | EMQX Cloud 光伏储能**万级网关平滑迁移**落地拆解(不改固件、不换域名):DNS 切换 + REST 分批踢连接 + **先生产者后消费者**;遥测走 Kafka / 高敏感告警走 HTTP 直达 / >1MB 大文件走旁路;认证缓存条数=连接数。⚠️ **官方文档核对**:Kafka 批量默认 **896 KB**(原文归错层)、**专有版起价 $234/月**(原文不提成本)、告警链路 buffer 要用 disk。 |

---

## 🌐 [web-frontend-ui/](web-frontend-ui/) — Web 前端 / UI 库 / 3D / WebGPU(23)

| 文档 | 一句话 |
|---|---|
| [agoraFlat](web-frontend-ui/agoraFlat.md) | 声网开源的 Web/Desktop/Android 全端在线互动教室。 |
| [fileViewer](web-frontend-ui/fileViewer.md) | ⭐3,117 的纯前端文件预览组件库:浏览器内预览 **275 个扩展名 / 47 条管线**,Worker + WASM + 随包字体,资产全可自托管(政企内网离线)。⚠️ 文章实核:275/225/50/47 与 **7207 个文件**四个数字**精确命中**,但漏了三件更硬的——**① high-fidelity 只占 51 个扩展名**(另 216 个是"结构可读"不保证还原,选型必须按 `supportLevel` 过滤);**② `@file-viewer/ppt` 内置水印,去水印需商业授权**(比 CAD 的 AGPL 更易卡交付);**③ bus factor ≈ 1**(一人占 87.4% 提交)。实测 core 2.5 MB / web-full **107.5 MB**,npm 周下载 core 42,806 vs full **1,203** —— 生产的正确姿势是 core + 按需 preset,不是 full。 |
| [animeJs](web-frontend-ui/animeJs.md) | juliangarnier/anime 的 v4 动画引擎(73.4k★ MIT),一套 `animate()` API 同时驱动 CSS / SVG / DOM / JS 对象 / Three.js 物体;零运行时依赖,ESM tree-shake 子路径(animation / timeline / stagger / svg / waapi / adapters/three);和 GSAP 对照下适合 sanfine.art 首页 hero / 卡片 stagger / SVG 描边动效。 |
| [artemis-art-direction](web-frontend-ui/artemis-art-direction.md) | Artemis 的视觉风格 = Blueprint × 太空电影 × 琥珀橙焦点色的工程解读。 |
| [artemis-redradman](web-frontend-ui/artemis-redradman.md) | Three.js 在浏览器里复刻 NASA Artemis II 载人登月任务(14 阶段 / 16 飞行器组件)。 |
| [Kenney](web-frontend-ui/Kenney.md) | 老牌游戏素材站（CC0）：数千个 2D/3D 模型、UI 组件、图标，画风统一，Asset Forge 无代码 3D 生成器。网页小游戏首选。 |
| [kage](web-frontend-ui/kage.md) | Meng To 的 244 KB 单 HTML 文件 Three.js 京都夜行寺(scroll-driven 镜头推进)。 |
| [mapcn](web-frontend-ui/mapcn.md) | shadcn 风格的 React 地图组件库(MapLibre GL + Tailwind v4),一行注入。 |
| [mediaPipeTasksVision](web-frontend-ui/mediaPipeTasksVision.md) | Google MediaPipe 端侧视觉任务 SDK,15 个开箱即用 Web API,WASM + GPU。 |
| [ZzFX](web-frontend-ui/ZzFX.md) | 极轻量 JS 音效生成器（< 1KB）：20 参数实时合成复古音效，纯代码无音频文件，MIT 许可，Game Jam 首选。 |
| [nova3d](web-frontend-ui/nova3d.md) | AI 不直接生成网格而写 Blender Python 构造程序,输出结构化 GLB。 |
| [odometer](web-frontend-ui/odometer.md) | HubSpot 的 JS/CSS 数字动画库,< 3kb,翻牌式数字滚动过渡。 |
| [pascalEditor](web-frontend-ui/pascalEditor.md) | R3F + WebGPU 的开源 3D 建筑/BIM/数字孪生编辑器,自带 MCP server。 |
| [portPilot](web-frontend-ui/portPilot.md) | ⚠️ **用户给的 `agentthink/port-pilot` 不是项目本体,而是 2026-11-22 建的再发布快照** —— 与上游 `jerry-token/serialbot` 的 `222d543` **tree hash 完全一致、`diff -rq` 零差异**,但**不是 GitHub fork**(`fork:false`)、单 commit `init`、作者留名 "Your Name"。上游作者本人来开了 issue 声明此事。⭐ **快照冻结了 2 个已修漏洞**(`url 2.5.8` → RUSTSEC-2026-0592、`cookie 0.18.2` → RUSTSEC-2026-0594,cargo-deny 直接红),且落后上游 **85 个 commit**。⭐ 该账号是**镜像农场**(136 个公开仓 / 99 个 `fork:false`,抽查 3 个上游 tree 全对上)。附 4 步判定脚本 + tree 对拍法。上游本体则是**给 AI 用的硬件验证闭环**:MCP 17 工具 + `Guard` 逐次人工审批 + **token/loopback/Host 白名单/Origin 全拒四道锁**,`io.wait_for` 把 28 KB 日志压成 52 字节。 |
| [scDatav](web-frontend-ui/scDatav.md) | Three.js + React 19 数据大屏:一张四川地图做出地形纹理/热力起伏/蓝色电力风/GLB 拆解 4 种风格,Apache-2.0 可商用。 |
| [humanAtlas](web-frontend-ui/humanAtlas.md) | React + Three.js + BodyParts3D 4.0 的 3D 人体解剖浏览器,2234 mesh + 3432 概念 + 爆炸图。 |
| [shinjukuIndoorThreejsDemo](web-frontend-ui/shinjukuIndoorThreejsDemo.md) | 日本国土交通省新宿站室内 GIS 数据丢进 Three.js 做 3D 分层楼栋 + 流光行人。 |
| [stadiView](web-frontend-ui/stadiView.md) | 纯过程化生成的 3D 足球场座位预览 demo,Three.js + GSAP 飞进任一座位。 |
| [three-screen-lab](web-frontend-ui/three-screen-lab.md) | 七个可视化大屏(风电 / 工厂 / 人口 / 巡检 / 农业 / 工业 / 园区)的作品集框架深度审计 + **二次独立复核**:注册表驱动构建 + 内容哈希离线单文件 + SHA-256 素材溯源,七个场景全程序化建模(不依赖外部 CAD)。⚠️ P0/P1 缺陷:CI 分支 `master`≠`main`(**仅公开快照**,上游用 master 部署正常)/ 三屏不遵守 `VizLabRuntime` 生命周期契约 / 人口页声明 1920×1080 实渲 2160×1200 / 真实七普数据标 2022 且无演示标注 / 台湾港澳选区后永久变暗 / 巡检三指标共用 `56,797`。**92% 素材可逐字节重建,仅 5 张装饰 PNG 走"生成物/所有者授权"非标准 OSS 许可**。🔺 复核推翻原结论:3 个浏览器失败真因是**布局零余量**而非字体差异(四字体强制替换溢出不变);来源**可完整核验**(三仓 tree hash 相同 / 授权 commit d20e8078);园区 `setLayer` **非空操作**。 |
| [threeui](web-frontend-ui/threeui.md) | Meng To 出品的 Three.js 3D UI / Shader / Hero 组件目录(Community 版 164 个)。 |
| [tripo](web-frontend-ui/tripo.md) | VAST 的 AI 3D 大模型公司,主打原生四边面拓扑 + 按面数预算直出。 |
| [vgpu](web-frontend-ui/vgpu.md) | Vercel Labs 的 WebGPU 库(TypeScript, 25KB),设计给 AI agent 用。 |
| [weatherNext](web-frontend-ui/weatherNext.md) | DeepMind 全球天气预报 AI 模型家族(GraphCast / GenCast / WeatherNext 五代)。 |

---

## ⚡ [developer-productivity/](developer-productivity/) — 开发者生产力 / 个人项目(8)

| 文档 | 一句话 |
|---|---|
| [programWangPrivateProjects](developer-productivity/programWangPrivateProjects.md) | 程序汪公众号私活案例集,按文章为单位 append(技术栈 / 商业模式分析)。 |
| [ReArk](developer-productivity/ReArk.md) | HarmonyOS + Android 桌面逆向与 AI 辅助分析工作台(静态分析 + 真机投屏 + LLM Agent 三合一)。 |
| [remote-obd-deep-analysis](developer-productivity/remote-obd-deep-analysis.md) | 远程 OBD USB 诊断方案的深度技术分析(12 节,含 USB over IP 协议 / XTCP 打洞 / HEX-V2 VCDS 协议栈 / 车载恶劣环境生存策略)。 |
| [remote-obd-usb-over-ip](developer-productivity/remote-obd-usb-over-ip.md) | 车载 OBD 远程 USB 透传(N1 + VirtualHere + FRP/XTCP),27 节文章 + 6 大实际坑 + 8 大可迁移场景。 |
| [sdrangel](developer-productivity/sdrangel.md) | SDRangel 开源软件无线电「全家桶」工作台(87 插件 / 10 硬件 / Rx+Tx, NOAA / AIS / FT8 / LoRa, 4059⭐) |
| [press-fit-guard](developer-productivity/press-fit-guard.md) | 新能源三电压装上位机:全行程位移-压力包络线判定替代只看峰值,Modbus 从站仿真 + SQLite WAL 追溯(⚠️ 仓库空仓,内容来自公众号文章) |
| [hermes-feishu-gateway-bug](developer-productivity/hermes-feishu-gateway-bug.md) | Hermes feishu gateway 入站缺 `message_id` 时静默丢弃整条消息(仅 DEBUG 日志)。含已装 fallback patch 的 6 处一手复核,以及 cron 监控被 `grep -c` + `set -e` 静默打挂 12 天的第二层 bug。 |
| [mygo](developer-productivity/mygo.md) | `github.com/egoist/mygo` —— **用 Go 写跨平台桌面应用的框架**(39 天 ⭐4,445)。**零 cgo + 同一份 UI 跑浏览器(WebGL 2)+ Go→TS 绑定自动生成** 三条差异化;**21 个官方 showcase**(真 zsh 终端 + Git TUI + AI 邮件客户端);~7 MB / 35 MB / idle 0.005% CPU。⚠️ 39 天 v0.7.4,生产押注风险高,移动端不在范围。 |

---

## 📌 [misc/](misc/) — Misc / 专项主题

#### 🎮 [misc/OS-gaming-console/](misc/OS-gaming-console/) — 掌机 / 自定义 firmware(2)

| 文档 | 一句话 |
|---|---|
| [Mindustry](misc/OS-gaming-console/Mindustry.md) | 一人开发 9 年的 GPL-3.0 开源工厂塔防:四渠道分层定价(itch 自愿付费 / Play+F-Droid 免费 / iOS $1.99 / Steam $9.99),零广告零内购零 DLC,约 130 万份 / $630 万。 |
| [leaf-deploy](misc/OS-gaming-console/leaf-deploy.md) | Miniloong Pocket 1 掌机的自定义固件,SD 卡安装 / OTA 升级 / recovery 回退(基于 v0.11.0)。 |

#### 📚 [misc/open-source-games/](misc/open-source-games/) — 开源游戏清单 / 生态索引(1)

| 文档 | 一句话 |
|---|---|
| [open-source-games](misc/open-source-games/open-source-games.md) | 18.4k★ 策展型开源游戏清单(177 个游戏/项目,19 分类)。**实测复核其 issue #128 链接健康报告**:10 个 archived 仓库 **10/10 属实**;15 条"死链"是 Wikipedia 嵌套括号导致 URL 被截断的**误报**(README 原文链接其实完整)。附 21 个主流游戏的语言/⭐/最后 push/archived 实测表 + 列表解析脚本(含 `re.M` 陷阱)。 |

#### 🌾 [misc/agricultural-cv-datasets/](misc/agricultural-cv-datasets/) — 农业作物检测数据集(1)

| 文档 | 一句话 |
|---|---|
| [AgriculturalCropDetectionDatasets](misc/agricultural-cv-datasets/AgriculturalCropDetectionDatasets.md) | 14 个免费农业作物检测/分割数据集速览（玉米/大豆/烟草/土豆/甜菜/卷心菜/萝卜/水稻/棉花），含 GSD、环境差异、注释质量选型指南，Roboflow Universe 获取渠道，全部 CC BY 4.0。 |

---

## 📊 统计

| 分类 | 文档数 |
|---|---|
| 🤖 ai-vibecoding-agents | 43 |
| 🛠️ ops-cybersec-dba | 39 |
| 🌐 web-frontend-ui | 23 |
| ⚡ developer-productivity | 8 |
| 📌 misc/OS-gaming-console | 2 |
| 📚 misc/open-source-games | 1 |
| 🌾 misc/agricultural-cv-datasets | 1 |
| **分类小计** | **117** |
| 根级（未分类） | 1 |
| **总计** | **118** |

(117 个被分类的 doc + 1 个根级 doc + 1 个根 README.md + 1 个 CONTRIBUTING.md)

---

## 🔗 相关项目

- **iswiki 主仓**: <https://github.com/ishadowland/iswiki>
- **liuyin**(作者): <https://github.com/ishadowland>
