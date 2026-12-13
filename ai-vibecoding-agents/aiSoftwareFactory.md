# AI 软件工厂 — 最佳实践、工作流与人类的角色

> 学习笔记 · 调研时间 2026-12-13
> 视频: <https://www.youtube.com/watch?v=SBO5VsoPNE4>（Jim AI Notebook《軟體工廠來了，工程師變廠長？》2026-12-12，18:18，3,306 播放）
> 原始演讲: Dex Horthy《Why Software Factories Fail》· Factory《Stop Prompting, Start Delegating》· Uber《Factory Engineering at Uber》
> 规格: <https://github.com/warpdotdev/open-factory-spec>（MIT）· 案例库: <https://github.com/warpdotdev/warp-factory-examples>
> License: MIT（Warp 规格与案例库）· Apache-2.0（strongdm/attractor、strongdm/cxdb）

---

## 📌 Abstract（摘要）

**核心命题**：软件工厂的瓶颈从来不是"生成"，而是"验证"。人类在工厂里的位置不是"出货门前一站站盖章的人"，而是**设计这条生产线、并决定每个闸门放在哪里的那个人**——具体表现为三件事：**在 AI 动工前做决定、审计计划（而非逐行审代码）、把自己的判断编译成规则和闸门**。

**方法论骨架**（本笔记的结构）：

| 层 | 核心问题 | 一手依据 |
|---|---|---|
| 0 · 术语 | 「软件工厂」「关灯工厂」「亮灯工厂」各指什么 | Osmani 2026-07-20 / Horthy / Dan Shapiro |
| 1 · 诊断 | 为什么"多花 token"解决不了 | RL 奖励函数里没有"可维护性"这一项 |
| 2 · 实证 | 真实工厂长什么样 | Uber Minion / Factory Workstreams / Warp 规格 / StrongDM |
| 3 · 实践 | 最佳实践清单 | Horthy 四层前置决定、lint 规则化、闸门分级 |
| 4 · 角色 | 人站在哪里 | Osmani「外循环归人，内循环归 agent」 |

**最狠的一条洞察**：Osmani 把它叫 **comprehension debt（理解债）**——代码库存在量与人类仍能理解的量之间的缺口。关灯工厂不偿还这笔债，而是**一边测试全绿一边疯狂累积它**；而偿还唯一有效的时机，是**代码还没写出来之前**。

⭐ **但评论区把可信度撕开了一个口子**：全片只有 2 条评论，其中唯一一条实质评论（@AlexC_2026）指出——**工厂真正的限制是"要有明确的规格"**，而现实组织里老板一拍脑袋、需求天马行空，**再强的模型也救不了**。这等于说：技术侧的所有最佳实践，前置条件是组织侧肯先写清楚需求。这条评论没有出现在任何一场演讲里，是本片最有价值的增量。

---

## 一、一手材料清单与核验

本片是**二手综述**（AI 配音旁白 + 三场演讲的短段剪辑），所有硬数据都来自下列一手源。本笔记**逐条回到一手源核过**，并标出视频的 3 处不精确。

| 一手源 | 类型 | 许可 | 本笔记用它核了什么 |
|---|---|---|---|
| Dex Horthy《Why Software Factories Fail》(AI Engineer World's Fair 2026, 19:18, 2026-07-23) | 演讲 + **官方逐字稿页** | — | RL 训练信号缺陷；四层前置决定；3–6 个月观察；"好 PR 是一种享受" |
| Ross Cefalu / Dex Horthy / Kyle Mistele《Stop Prompting, Start Delegating》(AI Engineer Code Summit 2026, 61:25, 2026-12-04) | 演讲 + **官方逐字稿页** | — | Workstreams 架构；6 个起步工作流；22/5/2 PR 规则；37 PR 事件；lint 规则自动化 |
| Adam Huda / Ty Smith《The Infinite Improbability of Factory Engineering at Uber》(PortCon 2026, 37:10, 2026-11-25) | 演讲（YouTube 字幕） | — | 5,000 工程师；15% PR 走 Minion；green lane 100 内部项目；floating/verified main 双分支 |
| Warp Open Factory Spec v0.1 (2026-12-09 建仓) | 规范 + 22 个案例工厂 | MIT | 工厂即代码的目录结构；Blueprint 三概念（stage/transition/gate）；5 座代表工厂逐个拆 |
| StrongDM AI《Software Factories And The Agentic Moment》(2026-02-06) | 公司博客 | — | 两条铁律；scenario/satisfaction；Digital Twin Universe；$1,000/天法则 |
| Simon Willison 2026-02-07 | 第三方评论 | — | 对 $1,000/天的经济学质疑（= $20,000/月/人） |
| Addy Osmani《Software Factories, Light and Dark》(2026-07-20) | 第三方长文 | — | loop→harness→factory 三层；back pressure 法则；comprehension debt；"人从未离开工厂，只是换了位置" |
| Dan Shapiro《The Five Levels: from Spicy Autocomplete to the Dark Factory》(2026-01) | 原始框架 | — | "Dark Factory" 一词的出处 |

**视频的 3 处不精确 / 遗漏**（本笔记已按一手源纠正）：

1. ⚠️ **"SWE-bench" → 实为 SWE-bench *Multilingual***（官方逐字稿明确）。SWE-bench Multilingual 是 9 种语言的问题修复任务集，奖励是二元（0/1）的"修好了且没弄坏别的"。
2. ⚠️ **视频整段没有提 Faros AI 报告**——而那正是 Horthy 演讲开场的论据支点（22,000 名开发者、4,000+ 团队；**31.3% 的 PR 完全跳过审查**；每 PR 审查意见更多更长；事故与人均 bug 上升）。视频只用了 Uber 的"CI 在烧"作为问题引入。
3. ⚠️ **视频没有 Osmani 的两条最锋利的管理学结论**：① *back pressure* 法则（"你只能给一个 loop 你能便宜且可靠验证的那么多自主权，一寸都不许多给"）；② **agent 的耐受步数经验值**（*3–10 步可靠，超过 20 步开始丢失主线*）。

⭐ **视频做对的一件事**：Horthy 原话的 ASR 字幕在 06:56 把"Dan Shapiro"识别成了 **"Dentsu Bureau"**（很可能是把人名听成了公司名）。官方逐字稿页确认是 **Dan Shapiro**，视频旁白也正确归给了 Dan Shapiro——**视频在这个点上是准确的，是 ASR 错了**。

---

## 二、核心命题：瓶颈不在生成，在验证

### 2.1 三层术语（Osmani 的分层，最值得先记住）

```
Loop      = 一个 agent 反复做一件事：取上下文 → 动作 → 校验 → 再来，直到满足条件
             （最小工作单元；上面的一切都只是 loop 叠 loop）
Harness   = loop 四周的墙：沙箱、可用工具、跨 run 的记忆、决定"完成"意味着什么的闸门
             （loop 是行为，harness 是行为运行的环境）
Factory   = 许多带 harness 的 loop 同时跑，由一个工作队列喂进去、从一个审查闸门流出到生产，
             人类从上方拥有整个东西
             （工厂不是更大的 agent，而是「用 loop 画成的组织架构图」）
```

⭐ **Osmani 的核心论断**：整张工厂图里，**几乎每个盒子都是零成本**（生成、测试、扫描，可以任意规模跑）。**只有一个盒子顽固地拒绝规模化 —— 那就是审查闸门**（图里那个琥珀色的 "judgment"）。所以整个争论（能不能关灯）的焦点就压在这一个盒子上。

### 2.2 为什么"多花 token"救不了（RL 奖励函数缺陷）

Horthy 的论证链（演讲 11:21–14:40）：

1. 写代码的模型有相当大一部分是**用强化学习训出来的**。
2. RL 的打分方式：给一批题目 → 模型反复做 → **新测试通过 + 旧测试没坏 = 1 分，否则 0 分**（Horthy 用 SWE-bench Multilingual 举例，任务量级约 15 分钟，源自 Redis / jq / Django 等真实开源仓；现场用 fastlane 的 Ruby 空指针 bug 走了一遍完整流程）。
3. 评测时会把**参考解（golden patch）**和**测试补丁**都藏起来，agent 提交后**先撤销它对测试文件的修改**（防止注释掉测试蒙混过关），再贴上保留测试跑新旧两套。
4. ⭐ **这套打分里，没有任何一处会因为"程序设计得差"而扣分。** 于是模型学到的是"让测试通过"——比如给不需要的地方包 try/catch、把类型硬转来转去。
5. **能不能直接给可维护性加分？** 难：**验证"能不能跑"是分钟级的，验证"烂架构的代价"是月/年级的**（Horthy 称之为 credit assignment 的时间差）。reward signal 跨不过这个时间差。
6. **那让另一个 AI 当评审呢？** Horthy：*如果模型真知道好代码长什么样，它一开始就会写出来*。AI 评审能**抬高下限**，但补不上这个洞。

**边界（Osmani 的补充，比演讲更冷）**：这是一个**结构性困境**，不是"还没训好"。*Tidy gradients are functionally impossible to compute*——训练系统期待的"瞬间、清晰的复杂设计评价"根本不存在。所以"等 GPT-7 就不用想了"这条路是**赌**，不是论证。

### 2.3 演进中的评测（视频完全没讲，是最值得补的部分）

Horthy 自己列了三个"更长的评测"（官方逐字稿给的官方链接，比演讲口述更精确）：

| 评测 | 出品方 | 补上了什么 |
|---|---|---|
| **SWE-Marathon** | Abundant AI（[arxiv 2606.07682](https://arxiv.org/abs/2606.07682)） | 超长任务（约 400 小时量级，Horthy 的描述）+ 更丰富的 reward channel；20 道自包含任务、人写参考解、多层验证 |
| **DeepSWE** | Datacurve（[deepswe.datacurve.ai](https://deepswe.datacurve.ai/)） | **原创**任务（不是从已合并的历史 PR 反推），降低"训练集污染"这条路径 |
| **FrontierCode** | Cognition | 多 PR 任务；⭐ **agent 自己写的测试如果对 pre-patch 代码也通过，就扣分**（说明这测试根本没证明自己抓得住那个 bug）；另有 judge model 评代码质量规则遵守 |

⚠️ Horthy 自己承认的限定：**benchmark 和 verifier 必须是两套独立数据集**（虽然结构相似）。且**到今天为止，没有能测"模型长期维持代码库质量"的好 benchmark**——他说"我没法证明我的观点"，这是**经验性诊断 + 评测缺口**，不是已证事实。

---

## 三、真实工厂长什么样：五座逐一拆

### 3.1 Uber Minion（PortCon 2026）— 全公司 15% 的 PR

**规模与事实**：

| 项 | 值 |
|---|---|
| Uber 工程师数 | ~5,000 |
| Minion 起点 | 约一年半前（≈2025 中） |
| 覆盖度 | **每月 15% 的 PR 由 Minion 产生** |
| 难度分布 | 起步是杂务（toil），现在已是**中等复杂度的功能**；后端仓采用快于移动端 |
| 质量 | 演讲称"我们指标上看到质量**稳定甚至在改善**" |

⭐ **诚实的一处自承**：被问及长期可维护性时，Uber 回答是——*"我们**还没看到**事故或 bug 变多，但这只能说明**短期**质量"*，长期可维护性**测不出来**，他们正在探索用 cyclomatic complexity 等架构信号喂回 agent。

**万圣节开场画面 demo（完整走一遍生产线的样板）**：

```
进料：规格 + Figma 设计 → 一位工程师送进工厂
  ↓
站 1 边写边查：代码风格 / 测试覆盖率当场跑，发现问题当场自动修
              → 在进入正式 CI 流程之前就修掉，CI 负担随之下降
  ↓
站 2 真机验证：在模拟器/模拟器上的真实 App 上跑，开着 flag 试一次、关着也试一次
              → 产出两个 PR（iOS + Android）
  ↓
站 3 全检查通过：Android 那个**没过** → 工厂收到失败信号 → 自动修好 → 再跑一次
  ↓
站 4 AI 审查：Uber 自建 agent，**只读无写权限**，每月扫**几十万**个 PR
  ↓
站 5 核准：green lane（详见下）
  ↓
站 6 合并：双分支模型
  ↓
站 7 回灌：万圣节过后，Minion 又提交了一个 PR 把这个画面删掉
```

⭐ **站 4 的一个真实教训**（很少被转述）：U Review 最初在审查意见上给**置信度分数**（"我有几成把握"），结果收件人一直在**争论这个数字本身**；后来改成标注**问题严重程度**，大家才比较好处理。⭐ **给人看的机器输出，"确定性"不如"严重性"好用**——这条直接可抄。

⭐ **站 5 green lane 的细节**：信号来自**变更风险、变更置信度、影响半径（blast radius）、团队自己的规则与合规、CI 回传的各类护栏**。已铺开约 **100 个内部项目**。但——

> **Uber 内部叫它 "green lane"，开发者们反而把它理解成 "the opposite lane"**：他们想知道"哪些是高风险的、要我亲自盯的"。设计闸门时，人关心的是**例外清单**，不是放行清单。

且**开发者在延迟上极敏感**：风险分 20 分钟才回来就太长了，要几分钟内。（落地动作：万圣节画面这种**直接出现在用户面前**的功能，**不进 green lane**，必须真人看过才上。）

⭐ **站 6 双分支合并模型**（很有工程味）：`verified main`（全部验证完成）与 `floating main`（刚合并、验证还在跑）两条指针。**高置信度变更先合并，验证完才算数，出问题由 agent 快速修或回滚**。配套的 merge queue（叫 **submit queue**）与自修复机制**已开源**。

⭐ **站 7 是全片最有说服力的一幕**：**工厂给自己修自己**——Minion 干活时遇到取不到数据、执行超时，**自己开一张问题单**，再由 Minion 去分析、修正、跑 eval 对比修正前后效果、提 PR、用原始实现做交叉验证。但演讲明确自承：**"这是个早期系统，人类仍在帮忙做 triage"**（问题单分类仍靠人）。且提出一个真实的陷阱：**agent 容易把修复过拟合到那一个具体功能**，需要人为判断"这问题是否该泛化成通用规则"。

### 3.2 Factory Workstreams（AI Engineer Code Summit 2026）— 一个人的多条生产线

**架构（自上而下）**：

```
总指挥 orchestrator（不自己动手，只分派 + 上下文持有）
   ↓ 共享文件夹 shared folder（计划 / 笔记 / 交接记录）——agent 之间与人之间的公共上下文
做事 agent（各自跑在独立机器/沙箱里）
   ↓ 自动化 automations（按排程或事件把工作叫起来）
```

⭐ **共享文件夹是真正的设计物**（Ross 的解释）：它承载**偏好与品味**——"把产品做得更好"在某些时候意味着**删掉某个功能**，这种判断没法编码，只能写进共享上下文；agent 被提示把那里当作**事实来源**，人和 agent 都从中读、往里写。

**6 个起步工作流**（官方逐字稿给的命名）：

| # | 名称 | 说明 |
|---|---|---|
| 01 | PARTNER · 核心开发伙伴 | 从 triage 一路到合并 PR，保持 main 绿 |
| 02 | DEFENSE · 漏洞发现与修复 | 每天扫最新漏洞 / 或整理 bug 报告挑最重要的；可只上报也可直接修，简单的**自动合并** |
| 03 | PROJECT · 迁移 | 换语言 / 现代化改造；**最放手**的用例 |
| 04 | RESEARCH · 自动化研究与发现 | 对着 eval 或指标跑实验并记录每次结果 |
| 05 | OPERATING SYSTEM · AI 开发自动化 | 把 QA / code review / 安全审查 / CI 都自动化掉，**让更多 PR 自己合并** |
| 06 | CUSTOM | 从空白目标开始 |

⭐ **工作流 02 的自治理由**很实在：漏洞这类任务**不需要你事先想清楚要什么**（需求天然明确），所以可以放更高自治度；但**"最终闸门是 click approve"这一步工程师必须在场**。

**三个具体 demo**：

1. **Horthy 自己那条**（约两周）：共用文件夹里先放**产品需求文档（PRD）、技术设计、要切成哪几片**，先传给产品经理和其他工程师征求意见，**大家讨论清楚 AI 才开工**。产出 **22 个已合并 PR + 5 个草稿 + 2 个待审**。
   - ⭐ **规则来自一次真实的翻车**：他一开始开了 30 个（自己都记不清是 30 还是 10 个）PR，**CI 团队叫他别再让审查机器人空转了**。于是定下铁律：**任何时刻只开 2 个 PR 等审，工厂盯着它们，冲突就更新、通过就合并，再从草稿里补一个上来**。PR 一被核准就自动合并。
2. **Kyle 的迁移线**（约一周）：**10 万行 Go → TypeScript**。这套系统是多个互连服务，所以**每个 agent 在自己的云端环境里起一个小型 Kubernetes 集群（K3D）**，把整组服务全跑起来，改完一段就拿整组测一次。
   - ⭐ **踩坑很实在**：以前 agent 都挤在自己的笔记本上，**为了抢同一个端口把彼此的服务关掉**。→ **Git worktree 只隔离文件、不隔离端口**；一看到 30/40/50 个 agent 同时跑，就该换成独立云沙箱。
3. **日常运维线**：叫总指挥**每天**扫一遍最新安全漏洞，或每天整理一次 bug 报告挑最重要的。**连业务团队也开始用**——一个客户开一条工作线，这个客户的来龙去脉都放在里面。

**⭐⭐ 全片最值得抄的一条机制（4:00–4:44）**：

> Ross：**"有位工程师非常反感 `useEffect`，我们上了 lint 规则不让加——现在整个代码库里一个 `useEffect` 都没有。"**
> 原因：**人做这件事会被开发速度拖住**（"我们的开发者肯定不会同意，这太花时间了"），**但 agent 拿到规则、跑一下、被 lint 拒绝，然后换个更好的写法**——**人可以极其强势，而不用付速度的代价**。

⭐⭐ 而这条机制可以**自动化**：Kyle 的建议是——**定期扫所有 PR 的讨论，把"人反复在说的同一句话"变成 lint / formatter 规则**。Factory 开源了 Oxlint 规则库（Rust 写的 TypeScript linter），还有 **JEV 插件可以自然语言写规则直接跑**；Dylan Mulroy（Cloudflare）也有公开规则集（把反复出现的 100 种 agent 模式沉淀成规则）。

**⭐ 另一条被低估的实践（4:12 附近）**：Factory 的 walkthrough **展示真实 diff，但由一个模型解释"用户会看到什么"**，再**录一段运行中 App 的视频**让审阅者核对那个解释。—— **把"人眼看不见的部分"变成"人能看见的证据"**，这是在把审查成本从"读代码"降到"看证据"。

### 3.3 Warp Open Factory Spec（2026-12-09，MIT）— 工厂即代码

⭐ 这是本片**最有实操价值**的一段：Warp 把整座工厂写成一个文件夹，可以直接抄。

```
my-factory/
├── factory.yaml                    # 必需：仓库、默认值、治理、可选 blueprint
├── stages/<name>.md                # blueprint 引用的阶段提示词
├── automations/<name>/automation.md# 事件 / webhook / cron 触发的入口
├── workers/
│   ├── foreman/worker.md           # 总指挥（workerRole: foreman）
│   └── <name>/worker.md + skills/  # 专家工人（triage / spec / implement / review）
├── runners/<name>.yaml             # Linux / macOS / Windows 沙箱
├── webhooks/<name>.yaml            # 第三方 webhook 源
├── skills/                         # 全厂共享的 Agent Skills（SKILL.md）
├── scorers/<slug>/scorer.md        # LLM-as-a-judge 评分器
└── benchmarks/<suite-slug>/        # 回放真实任务，pin 到具体 Git commit SHA
```

**三个目标**（Warp 自述）：**版本化**（工厂进 git，可以 diff、回滚）、**可复现**（proven 架构可跨团队分享）、**可改进**（用自己的数据打分与 benchmark）。

**Blueprint 三个核心概念**（⭐ 这就是"闸门"的形式化）：

| 概念 | 含义 |
|---|---|
| **Stages** | 工位：triage / 写规格 / 实现 / 代码审查 |
| **Transitions** | 用**自然语言**写的流转规则（不是机械 if-else）——"当改动跨多个服务时必须先有规格，小 bug 修复可以从 triage 直接到实现" |
| **Gates** | **人在此处暂停等待**的检查点；闸门开着（`when` 成立）时阶段就停住，直到人的回应满足 `outputs` |

⚠️ 规格里的一条硬约束（`SPEC.md` §5.3）：**`end` 必须从 `start` 可达**；**闸门是"有序暂停点"**，出边 `to` 可以引用闸门答案。

⭐ **22 座示例工厂**（`warpdotdev/warp-factory-examples`，MIT），本片挑了差异最大的 5 座。逐座核过的要点：

| # | 工厂 | 结构 | ⭐ 值得抄的那一条 |
|---|---|---|---|
| 1 | `code-review-only` | 1 agent + 1 trigger | **最小的工厂**：主分支有 PR 就醒；草稿 / 进行中就跳过；只读、只留意见，**不改代码、不决定能不能合并** |
| 2 | `slack-to-pr` | foreman + implementer | 指定频道 @ 工厂 → 工头**在同一 thread 里先复述一遍需求**；需求太模糊就**问一个问题**；施工 agent 在独立 Linux 环境改码开 PR；工头把链接和测试结果贴回 thread。**审查与合并仍然是人** |
| 3 | `cve-remediation` | foreman + assessor + remediator + reviewer | **每周一 09:00 UTC** 排程扫库 → 先确认"这个漏洞跟我们的仓有没有关系" → 评估工人翻依赖确认受影响版本**真的在里面**、能否安全升级 → **破坏性升级或无补丁版本就停在闸门前等维护者明确选一条路** → 可安全升级的做**最小幅度**升级、跑测试、**重新扫描**、开草稿 PR → 审查工人检查、有问题退回 → 工头 worker.md 里写着 **"不准自己合并 PR"**。⭐ **配置文件里明写：无关的留言、或只是问个问题，都不算核准** |
| 4 | `product-change-implementation` | foreman + spec + implement + reviewer | **先写规格，等人核准**：工头先过滤（只是发问的 / bug 复现不出来的 / 要同时改多个仓的 → 退掉）→ 规格工人写规格放进**草稿 PR** → **停在第一道闸门**：人可以直接改规格、要求重写，或留言指名版本表示核准 → ⭐ **贴一个"已核准"标签或机器人留言都不算数**；**遗留的 spec-approved 标签永远不是核准信号**；**PR 一关，其核准就失效，替换版本需要重新核准** → 批准后施工 → 审查工人检查，明确错误退回、需要判断的**停在第二道闸门问人** |
| 5 | `multi-harness` | Warp Agent + Claude Code + Codex | 工头用 Warp 自己的 agent 收单分派；**施工用 Claude Code（opus）**；**审查用 Codex（gpt-5.3-codex, high reasoning）**。⭐ 官方注释理由：**写和审用不同家族的模型，审查才比较独立**。reviewer 的 prompt 里写着 **"Never approve or merge"**，handoff 阶段写着 **"A human merges; ending this workflow means handoff, not merge"** |

> ⭐ **这一组案例的真正价值不是"照抄这 5 座"，而是那句被反复写进配置的元规则**：
> **"无关留言不算核准" / "标签不算核准" / "PR 关了核准就失效" / "Never approve or merge" / "A human merges"** ——
> 这些是**把"人到底什么时候算数"写成机器可判定的条件**。工厂真正的安全网不在模型能力，在**这些字符串**。

### 3.4 StrongDM 关灯工厂（2026-02-06）— 连最后一道也不开

**团队与铁律**：

- AI 团队 **2025-07-14 成立**，一开始 **3 个人**（Justin McCarthy / Jay Taylor / Navan Chauhan）。
- 催化剂：2024 年 10 月 Claude 3.5 第二次改版后，**长程 agent 编码开始"累积正确性"而不是"累积错误"**；2024 年 12 月 Cursor YOLO 模式让这一点变得无可置疑。
- **两条铁律**：
  > *Code must not be written by humans*
  > *Code must not be reviewed by humans*
- **一条实践法则**：
  > *If you haven't spent at least $1,000 on tokens today per human engineer, your software factory has room for improvement.*

**人做什么**：写**规格**，再写一大堆 **scenario**——从使用者视角描述的完整操作过程。⭐ **这些 scenario 刻意放在代码之外**，写代码的 agent **看不到**，像一份不公开的考卷（StrongDM 自己用的词是 **holdout set**，借自模型训练）。

**⭐ 从 test 到 scenario 到 satisfaction**：

> 团队认为 **"test"这个词已经不够用了**——一个存在代码库里的测试，**可以被懒洋洋地改写成与代码一致**，代码也可以被改写成** trivially 通过测试**。于是他们把 scenario 定义为**端到端的 user story，存在代码库之外，可以被 LLM 直觉理解并灵活验证**。
>
> 成功判定从**布尔**（"测试套件是绿的"）转向**概率与经验**：
> **satisfaction = 在所有 scenario 的所有观测轨迹中，有多大比例的用户操作可能是满意的**。

⭐ **Digital Twin Universe（DTU）**：他们**做了第三方 SaaS 的行为克隆**——Okta、Jira、Slack、Google Docs / Drive / Sheets 的**分身**，复制其 API、边界情况与可观测行为。这样可以**每小时跑几千个 scenario**，不受速率限制、不触发滥用检测、不累积 API 成本，也能测试在真实服务上危险或不可能的失败模式。

⭐ **DTU 是用 agent 造出来的**：把某个服务的完整公开 API 文档倒进 agent harness，让它造出一个自包含的 Go 二进制版模仿实现。Jay Taylor 在 HN 上补充的保真度策略：**拿最流行的公开参考 SDK 客户端库当兼容性目标，目标永远是 100% 兼容**。

⭐ **经济学反转**（Osmani/Willison 都点了）：以前要造一个高保真的 CRM 内存副本，**永远经济上不可行**，几代工程师想做都会自我审查掉、连经理都不报，因为答案一定是 no。而 DTU 证明了**六个月前不可想象的事现在是例行操作**。

**⭐⭐ Willison 的关键质疑（视频没有）**：
> "$1,000/天/人" = **$20,000/月/人**。*"At that point this becomes more of a business model exercise: can you create a profitable enough line of products that you can afford the enormous overhead of developing software in this way?"*
> 他自己的替代方案是 **$200/月的 Claude Max**，"足够我实验各种 agent 模式"。

也就是说：**这条法则只在小团队/高价值产品的阶段成立，不是通用配方**。Simon 还指出一个被忽略的结构性变化：**当任何竞争者都能用几小时 agent 工作克隆你的新功能时，"可持续软件生意"的定义也变了**。

---

## 四、最佳实践清单（可直接抄）

### 4.1 人的三件事（Horthy 的最终答案）

> **一、在 AI 动工之前做决定**：做什么、架构怎么搭、程序怎么安排、先做哪一片。
> **二、审计划，不只审代码**；代码也只深入看关键部分。
> **三、把自己的判断写成规则和闸门**，决定哪里要人、哪里可以放行，**让工厂下一次自己记得**。

### 4.2 四层前置决定（Horthy 的"动工程序设计"，⭐ 最可迁移的一段）

| 层 | 内容 | 为什么不能省 |
|---|---|---|
| **L1 产品** | 要解决什么问题、做出来长什么样（可配 mockup） | 决定"什么算做对" |
| **L2 系统架构** | 有哪些元件、彼此怎么约定、数据怎么存 | 共享的高层图景 |
| **L3 程序设计** | ⭐ **函数叫什么、输入输出是什么、谁调用谁、类型与方法签名、程序布局、调用栈** | **Horthy 明确说这是最被忽略的一层**——大家以为架构对了模型就能"cook"，但架构对了并不settle程序内部的设计决定。他引用 Cloudflare 的 **Dylan Mulroy 把调用图（call graphs）当规划工具**的做法 |
| **L4 垂直切片** | 实现顺序、跨仓协调、每片之间如何检查——**每片都从数据库一路做到画面，做完就能单独检查**，而不是先做完所有数据库再做所有画面 | 模型倾向于出**水平计划**（先 A 后 B 再 C），垂直切片让每一步都可验收 |

> ⭐ **Horthy 的经验值**：**"在前面花 30 分钟做规划和对齐，能在审查时省下好几个小时。"** 官方逐字稿特意注明这是**经验估计，不是受控测量**。
> 机制很直白：**在还便宜的时候解决重要决定**，这样审查就从"发现并辩论决定"变成"确认这就是我们说好的"。

### 4.3 ⭐⭐ "好 PR 是一种享受"

> Horthy：*"基本上，情况是你**没有太多 PR**。如果你被 PR 淹没，其实是你有**太多坏 PR**——因为好 PR 审起来是一种享受。"*
> 他补充：*"即使一个 PR 只需要 20% 的返工（对很多 AI 生成的垃圾代码来说这已经是宽容的了），它对审阅者和提交者都是**情感与智力的负担**。"*

⭐ **这直接改变了管理动作**：不该问"怎么让人审得更快"，该问 **"怎么让 PR 变好"**。而 PR 变好的杠杆在 L1–L4 的前置对齐，不在审查环节加人。

### 4.4 把重复的判断编译成规则

| 层次 | 谁在做 | 怎么做 |
|---|---|---|
| 人手写的 lint / formatter 规则 | 传统 | 一直都在 |
| **从 PR 讨论里自动挖出来的规则** | Factory Workstreams | 定期扫所有 PR 讨论，把"人反复在说的同一句话"变成 Oxlint / formatter 规则；JEV 插件支持自然语言写规则 |
| **从历史事故自动生成的审查规则** | Uber | 有个 skill 收集既往事故/bug 生成初始审查规则；⭐ **生成的规则由一个对抗模型专门挑毛病，通过了才上线**（防过拟合） |
| **架构层面的架构决策** | 仍然是人 | Uber：正在设计**对 agent 更友好、隔离性更好**的架构决策，但**由人思考、agent 代为执行** |

> ⭐ **Factory 的复盘链最完整**：你审 PR → 对照检测模式 → **自动化把结论更新回 repo 里的 skill** → 下次 agent 直接按新规则干。**"我们永远不必说第二遍"**。
> Horthy 在 HumanLayer 阶段照抄了 Factory 的 `useEffect` 禁令（"我们偷的"）——⭐ **这条链子的价值在于：它把"人的偏好"从口口相传变成机器可执行的护栏，从而不必在开发速度上让步**。

### 4.5 闸门放在哪里（三种模式，方向相反）

| 模式 | 做法 | 代表 |
|---|---|---|
| **前置闸门**（收紧） | 涉及**数据库 schema 或对外 API 契约**的改动，规格写完必须先有人签核才能施工 | Warp `schema_signoff` 闸门 |
| **风险分级放行**（放松） | 低风险变更自动放行，把人的注意力留给高风险 | Uber green lane（约 100 个内部项目） |
| **双分支 + 事后验证**（延后） | 高置信度先合并进 `floating main`，验证完才算数，出问题 agent 快速修或回滚 | Uber verified/floating main |

⭐ **正面回答"谁算数"**（Warp 案例里的字符串，建议直接抄进自己的配置）：
- **无关留言不算核准**；**只是问个问题不算核准**
- **"已核准"标签 / 机器人留言不算核准**；**遗留的 spec-approved 标签永远不是核准信号**
- **PR 一关闭，其核准立即失效**；换版本要重新核准
- **"Never approve or merge"** / **"A human merges; ending this workflow means handoff, not merge"**

⭐ **以及两条不变量（规格级）**：
- **闸门是"有序暂停点"**，`when` 成立时阶段停住，等人回应满足 `outputs`
- **`end` 必须从 `start` 可达**（每个 scope 里）

### 4.6 ⭐ 亮/关灯的判据（Osmani 的 back pressure 法则）

> **"你只能给一个 loop 你能便宜且可靠验证的那么多自主权，一寸都不许多给。"**
> **"Generation 是个宽嘴，verification 是个窄脖子。加快嘴只会让脖子处的堆积更深。"**

**一个 loop  earns 全自动资格的条件**（三条同时满足）：
1. **检查便宜**
2. **高频运行**
3. **依赖一个不容易被糊弄的东西**——绿/红 oracle、类型门、property test、**带真实 rubric 的评审 agent** 都算
4. （外加）**oracle 要能立刻回答，且不随时间漂移**

**必须留灯的条件**：
- 答错了代价高，**且只有人能发现**（测试抓不到的微妙生产 bug）
- **影响半径大**
- **会影响一年以上工作的决定**
- agent 的**耐受步数**：可靠 3–10 步，**超过 20 步开始丢失主线**（Osmani 归给 Dex 的经验值）

⭐ **两种失败模式，Osmani 都点名了**：
> **全黑** → 四个月后你发现要**拆掉一切重来**；
> **全亮** → 没人能在时限内审完，**卡成一个巨型瓶颈**。
> **"真正难且需要技艺的工作，是决定每个开关放在哪。"**

### 4.7 维护性必须单独成环

⭐ **Horthy 的诊断**：模型**无法在无人引导下维持并改善代码库质量**。可维护性 = **改一处不会意外弄坏别处**（他引 Martin Fowler 的 **shotgun surgery** 这个 code smell，以及 John Ousterhout 的软件设计哲学）。

⭐ **Uber 的工程解法（值得抄）**：**不要指望功能工厂顺带产出可维护性**——
> *"如果我们只是一味往上爬（只推功能），而不推架构清理、不推死代码删除，**那你很可能处在更糟的状态**。"*

他们的做法是**并行投资两边**：
- 功能工厂（feature oriented）
- **维护环（maintenance loops）**——可以 enroll 一个 skill 定期跑在服务/移动端代码上：
  - **死代码清理**
  - **看生产 trace 做服务优化**
- 并在推进**架构信号**（cyclomatic complexity 等）**喂回 agent**（但演讲明确说 cyclomatic complexity 不是完美指标，只是"架构信号的一个例子"）

> ⭐ **Horthy's 结论**：**核心架构决策仍然需要人高度警觉地判断**——*"agent 动得太快，核心架构很容易越来越乱。"*

---

## 五、人类的角色与位置（用户核心问题的直接回答）

### 5.1 一句话

> ⭐ **Osmani**：*"注意，这个人从未离开工厂。他只是换了位置。"*
> *"你不再站在产线上写改动；你在产线末端**设计它、守着闸门**。"*

### 5.2 内循环 / 外循环的分工

| | 内循环（inner loop） | 外循环（outer loop） |
|---|---|---|
| **谁做** | agent | **人** |
| **做什么** | 调查 bug、写诊断、实现修复、跑测试、写报告 | **判断这是不是解决该问题的正确方式**；验证诊断与实现是否站得住；批准变更；**承担判断错误的后果** |
| **交接面** | — | **证据**：diff、测试、日志，以及**把它们串起来的一段简短说明** |
| **为什么可监督** | — | **类型、测试缝（seams）、rubric** —— 这些让"监督"不必等于"为每次改动干很多活" |

⭐ Osmani 对这段的定义非常准，值得原样记住：
> **"核心仍然是那份人类判断比任何纸面与算力的流水线都做得更好的工作。"**
> **"机器人在黑暗里操作没问题，但人类得看得见他们在做什么。如果工厂地面上全黑，你什么也看不见，甚至找不到开关——危险就在那儿。"**

### 5.3 人在工厂里的具体位置（一张表）

| 位置 | 具体动作 | 证据锚点 |
|---|---|---|
| **上游：决定** | 写规格（PRD）、技术设计、切片计划；**讨论清楚 AI 才开工** | Factory Horthy 两条 demo 线；Horthy L1–L4 |
| **上游：立架构** | 组件契约、数据模型、约束；⭐ **程序设计层（类型/签名/调用图）** | Horthy 演讲 15:59 段 |
| **闸门：审批** | 规格签核（schema/API 变更）、破坏性升级决策、**合并** | Warp `schema_signoff`；CVE `breaking-upgrade-decision`；Uber "A human merges" |
| **中游：审计划** | 审 PRD / 规格 / 切片计划，而非只审最终 diff | Horthy "审计划，不只审代码" |
| **中游：审证据** | 核对"模型说用户会看到什么"与**运行中 App 的录屏** | Factory walkthrough 4:12 |
| **中游：定规则** | 把反复的判断写成 lint / rubric / 审查规则 | Factory（PR 讨论 → Oxlint 规则）、Uber（事故 → 规则 + 对抗模型） |
| **下游：保架构** | 核心架构决策；**维护环**（死代码、trace 优化、架构信号） | Uber Q&A 33:00 段 |
| **下游：担后果** | 出事时接盘——⭐ **而这恰恰是关灯工厂省下的时间的真正去处** | Horthy："网站挂着，用户很不高兴" |

### 5.4 ⭐ 人**不该**做的事（明确划界）

| 不该做 | 为什么 |
|---|---|
| **站在出货门前逐张盖章** | 那就是全工厂最慢的一关；瓶颈没解决，只是换了个人肉瓶颈 |
| **当"审代码"的机器** | 人的稀缺性在判断，不在阅读；且"好 PR 是一种享受"——坏 PR 才需要人肉对抗 |
| **为 agent 速度让步而放弃强观点** | ⭐ **人做 lint 规则会被开发速度拖住；agent 不会**。人应该更强势，不是更宽松 |
| **期待"等模型变强就不用想了"** | Horthy 明确说这是赌（"bitter lesson be damned"）；Osmani 说这是**结构性**问题不是"还没训好" |
| **在规格没写清楚时开工厂** | ⭐ 评论区唯一实质评论的核心：**"所有工厂都一样：要有明确的规格"**——这条不成立，上面全部最佳实践都是空转 |

---

## 六、评论区（2 条全量）

**视频评论总数：2**（`comment_count = 2`）。其中 1 条是 UP 主自己置顶的结尾提问，1 条是观众实质评论。**这个"没人讨论"本身就是结论**——但下面这条唯一的实质评论，恰好击中了一整场演讲都没讲的层面。

### 6.1 置顶（UP 主 @JimAINotebook，0 赞）

> *"如果你是工程師，你願意讓 AI 寫的程式，不經過任何人看就上線嗎？"*

**价值**：这是本片的收束问句，也是**全片唯一没有被回答的问题**——注意结尾旁白给出的答案是折中的"人可以决定哪里开灯、哪里关灯"，**而没有正面回答"完全不给人看就上线"**。

### 6.2 @AlexC_2026（0 赞，唯一的实质评论）

> *"軟體工廠不管是概念還是規劃都很簡單，但所有的工廠都有一樣的限制：「要有明確的規格」。光是這一點就已經把大部分慣老闆體系的公司打進回收桶了。常遇到的狀況是老闆一言堂，一拍腦門就想瞎搞，不認真市調，無視市場缺口，需求不明確，規格天馬行空，然後開口就叫開發團隊變魔術，不賣錢再來罵開發團隊。公司不賺錢是因為開發嗎？笑死，「袂生，牽拖厝邊」¯\\_(ツ)_/¯ 這種狀況就算把各家最強模型都請出來也做不了事，救不了火"*

**这条为什么有价值**（三层）：

1. ⭐ **它把讨论层级整体上移了一层。** 前面三场演讲谈的都是**工程侧**：训练信号、harness、lint、闸门、架构。**这条评论指出真正的瓶颈可能在组织侧**——"规格"这件事在很多公司根本不存在，因为决策机制是"老板一言堂"。**在这种情况下，工厂不是不能用，是没有原料。**
2. ⭐ **它精确命中了 Horthy 的 L1（产品）层。** Horthy 的整套方案的第一层就是"**产品评审：确定要解决什么问题、期望行为、必要的 mockup**"，而且官方逐字稿特别强调"**小事不用走这一套**"——意味着**大事必须走**。评论区的话，翻译成 Horthy 的语言就是：**"你的工厂缺的是第一层。"** 这是一条**从外部独立验证了 Horthy 方案前提**的评论。
3. ⭐ **它指出了"自动化叙事的归因错误"**：把公司不赚钱归因给"开发团队变不出魔术"，而这套工厂叙事的隐含假设恰恰是"**开发团队变魔术**"。所以**这家公司的核心矛盾不会被这套工具解决**——**技术方案不解决决策问题**。

**证据强度标注**：⚠️ 这是一条**存在性提示（existence proof），不是统计结论**——它没有给出任何案例数据（无样本量、无行业分布、无前后对照）。但它指出的机制是**结构性的而非偶然的**，因此作为"前置条件的提醒"是有效的。

### 6.3 ⭐ 结构性观察：评论区处在哪一层信息上

| | 视频/演讲覆盖的层 | 评论区覆盖的层 |
|---|---|---|
| 训练信号 / RL 奖励缺陷 | ✅ Horthy 完整讲 | ❌ 无一条触及 |
| harness / loop / factory 分层 | ✅ Osmani 完整讲 | ❌ 无一条触及 |
| lint 规则化 / 闸门设计 | ✅ Factory + Warp 完整讲 | ❌ 无一条触及 |
| 回灌 / 自修复 / 双分支 | ✅ Uber 完整讲 | ❌ 无一条触及 |
| **组织决策与规格质量** | ⚠️ **只作为 L1 的技术环节出现，未被当成"前提失败模式"讨论** | ⭐ **唯一直击这一层的评论** |

⭐ **结论**：**两场演讲 + 一篇文章都在讲"工厂怎么造"，只有这条评论在问"这座工厂有没有原料"**。这不是"评论区质量低"，而是**信息层错位**：观众与演讲处在同一层，评论区的增量恰在演讲的隐含前提上。

**剔除项说明**：完全剔除 0 条（2 条全部收录，其中 1 条为 UP 主自置顶提问）；"未收录但需说明"0 条。

---

## 七、跟我们的关系（用户工作相关）

⭐ 本片的方法论与用户当前的实践**已有三处高度重合但未被显式命名**，也有三处可以直接落地。

### 7.1 已被用户实践覆盖的部分（本笔记只是给它们补上名字）

| 用户现有实践 | 本片里的对应物 | 补上什么名字 |
|---|---|---|
| **"需求澄清 → 架构冻结 → 编码"三阶段，每阶段不批不进入下一** | Horthy 的 **L1–L4 前置决定** | 用户的三阶段≈L1/L2 + L3 程序设计 + L4 切片；**可以把它形式化成"开工前的文档门"，这就是"把判断写成闸门"的最小版本** |
| **视频搬运的 Playwright 脚本 + 明确的失败处理**（路径空格、组件就绪、重试） | Factory 的 **foreman + worker 分工 + 闸门** | 用户脚本里的"上传前检查"就是**一个自建闸门**；缺的是**"什么算核准"的明文规则**（Warp 那几条字符串） |
| **cron 定时核验投稿过审** | Uber 的**维护环**（定期跑一个 skill 去看状态） | ⭐ 用户已经有"定期巡检"的动作，可复用"维护环"这个抽象把它规范化 |
| **多 profile（general / default）分离** | Warp 的 **runner 隔离**（每个 worker 独立沙箱） | 用户解决了"端口/环境互撞"的**同一类问题**，但手段是 profile 而非沙箱；Warp 的答案是"到 30/40/50 并发就换独立沙箱" |

### 7.2 可以直接落地的三件事

1. ⭐ **在 iswiki 这类"人写的文档"里，先写 L1–L4 再写内容**。用户已有 `implementation-plan`（写实现计划）和 `writing-plans`（bite-sized tasks）两个 skill——**它们缺的正是 L3「程序设计：类型/签名/调用关系」这一层**。Horthy 明确说这是最被忽略的一层，也正是"模型架构对了也能写出烂代码"的那一层。
2. ⭐ **给"人工确认"写明文规则**，抄 Warp 的字符串：什么算批准（人回复 + 指名版本）、什么不算（标签 / 机器人 / 无关留言）、批准什么时候失效（PR 关了 / 版本换了）。用户的 `clarify` / `approve` 流程目前靠对话隐式约定，**写进配置就成了机器可判定的闸门**。
3. ⭐ **把"人反复在说的同一句话"变成 lint 规则**——这是用户场景里最可能立刻见效的一条。用户的 agent 反复被纠正的那些点（**比如路径不能带空格**、**不能信 README 的版本号**），目前都还在 MEMORY/skill 里靠"记得说"，**变成确定性检查之后就不用再说了**。⭐ Factory 的 `useEffect` 案例说明了为什么这条对 agent 比对人更有效。

### 7.3 ⚠️ 一个必须说清的边界

Horthy 自己把这条边界划得很清楚，而**用户当前的场景大部分落在"亮灯"那一侧**：

> *"这些讲的是要维护好几年的复杂系统。如果只是周末写个小工具，让 AI 尽情发挥也没关系。"*
> Osmani 的同款表述：**"周末玩具和业余项目……几个月的开发周期通常足够把东西弄到能跑。"**

⭐ **判定标准不是"代码多复杂"，而是"这段代码的生命周期有多长、坏了谁受影响"**：
- 一次性脚本 / 个人工具 / 内部小脚本 → **可以全关灯**（Factory 的迁移线、Uber 的死代码清理环就是这一类）
- 长期维护、多人协作、对外接口、影响收入的产品 → **必须留灯**，且灯要**尽量往前移**（L1–L4 + 前置闸门）

**一条容易被忽略的量化提醒**（Horthy 的亲身体验）：*"如果你们认真跑几个月，**总会碰到一个 agent 解决不了的问题**——用了最好的提示、做了研究、试着重现，还是解不掉，**最后只能回头去挖那份你三个月前就没在读、也再也没读过的代码**。"*
⚠️ 他自己强调这是**感觉，不是证明**（*"这只是我的感觉，没办法证明，因为现在没有好的测验能测量这件事"*）——但**这个失败模式值得在项目里预留应对**：**代码库要有人读，或者至少要有 agent 读**。

---

## 八、风险与存疑

| 项 | 说明 |
|---|---|
| ⚠️ **多数关键数字是单点自报** | Uber 的 15% / 5,000 工程师 / 100 个内部项目 / green lane；Factory 的 22 PR / 37 PR；StrongDM 的 $1,000/天——**全部是自报，无对照组**。本笔记未做独立验证（无原始数据集可查） |
| ⚠️ **"3–6 个月"是经验不是规律** | Horthy 自称 *"an observation from his experience rather than a universal threshold"*；Osmani 写的是"约四个月" |
| ⚠️ **Uber 的"质量稳定"是短期指标** | 演讲自己承认：**"这回答不了长期可维护性，这只是短期质量"**；长期信号"还在探索中" |
| ⚠️ **StrongDM 的 $1,000/天 = $20,000/月/人** | Willison 明确质疑这是否只是商业模型题；**用户规模的团队照抄会直接破产** |
| ⚠️ **Open Factory Spec 尚是 v0.1** | 仓库自述 *"initially maintained by Warp, with the intention of opening its development to broader ecosystem participation over time"*；`schemaVersion: v1alpha1`——**别当稳定标准用** |
| ⚠️ **Horthy's Claude Code 收入数字（$4B→$9B）** | 官方逐字稿特意标注 *"without specifying an accounting basis … serves as a growth anecdote, not a verified business comparison"*——**不可用作商业论据** |
| ⚠️ **Warp 的 22 座案例工厂全是 `acme/*` 假仓** | `factory.yaml` 里仓库写的是 `owner: acme / name: api-service`，**不是可直接运行的真实工厂**，是**模板** |
| ⚠️ **视频是 AI 配音 + 短段剪辑** | 旁白为 AI 配音（ElevenLabs），演讲片段被剪短后**上下文可能失真**；本笔记的所有硬数据均已回一手源 |

---

## 参考链接

**本片视频**
- <https://www.youtube.com/watch?v=SBO5VsoPNE4> — Jim AI Notebook《軟體工廠來了，工程師變廠長？》（2026-12-12）

**原始演讲（英文源）**
- <https://www.youtube.com/watch?v=Ib5GBkD555M> — Dex Horthy《Why Software Factories Fail》(AI Engineer World's Fair 2026)
- <https://ai.engineer/talks/Ib5GBkD555M-why-software-factories-fail> — ⭐ **官方逐字稿页**（含 102 组 slide 说明与限定语）
- <https://ai.engineer/talks/Ib5GBkD555M-why-software-factories-fail.md> — 同上 Markdown 版
- <https://www.youtube.com/watch?v=OU0iA4Xo3Xw> — Ross Cefalu / Dex Horthy / Kyle Mistele《Stop Prompting, Start Delegating》(AI Engineer Code Summit 2026)
- <https://ai.engineer/talks/OU0iA4Xo3Xw-stop-prompting-start-delegating> — 官方逐字稿页
- <https://www.youtube.com/watch?v=EBh4TtQi7Qs> — Adam Huda / Ty Smith《The Infinite Improbability of Factory Engineering at Uber》(PortCon 2026)

**规格与案例**
- <https://github.com/warpdotdev/open-factory-spec> — Open Factory Spec v0.1（MIT）
- <https://github.com/warpdotdev/open-factory-spec/blob/main/SPEC.md> — 规范性规格（§5.3 闸门与流转）
- <https://github.com/warpdotdev/warp-factory-examples> — 22 座示例工厂（MIT）
- <https://github.com/warpdotdev/warp-factory-examples/tree/main/examples/cve-remediation> — ⭐ 闸门写法最佳范例
- <https://github.com/warpdotdev/warp-factory-examples/tree/main/examples/product-change-implementation> — ⭐ "什么才算批准"的规则集
- <https://github.com/warpdotdev/warp-factory-examples/tree/main/examples/multi-harness> — 写用 Claude Code / 审用 Codex
- <https://github.com/warpdotdev/warp-factory-examples/tree/main/examples/code-review-only> — 最小工厂
- <https://github.com/warpdotdev/warp-factory-examples/tree/main/examples/slack-to-pr> — Slack 接单

**厂商一手材料**
- <https://factory.strongdm.ai/> — StrongDM《Software Factories And The Agentic Moment》(2026-02-06)
- <https://github.com/strongdm/attractor> — ⭐ **Attractor：仓库里只有 3 个 markdown 规格文档、零代码**（Apache-2.0，1,373★）——"用 agent 实现一个非交互式编码 agent"
- <https://github.com/strongdm/cxdb> — AI Context Store（Apache-2.0，536★）
- <http://factory.ai/news/humanlayer> — HumanLayer 并入 Factory（2026-11-04）
- <https://thenewstack.io/factory-acquires-humanlayer-agents> — The New Stack 报道（2026-11-05）
- <https://github.com/humanlayer/skills> — Horthy's `rpi` / `visual-pr` skill

**第三方评论与分析**
- <https://simonwillison.net/2026/Feb/7/software-factory/> — ⭐ 对 $1,000/天的经济学质疑 + DTU 技术细节
- <https://addyosmani.com/blog/software-factories/> — ⭐ **loop→harness→factory / back pressure / comprehension debt / 内外循环分工**
- <https://www.faros.ai/blog/ai-acceleration-whiplash-takeaways> — Faros AI 2026 报告（22,000 开发者；31.3% PR 跳过审查）
- <https://deepswe.datacurve.ai/> · <https://arxiv.org/abs/2606.07682> · <https://cognition.com/blog/frontier-code> — 三个新一代评测
- <https://swe-agent-bench.github.io/multilingual.html> — SWE-bench Multilingual
- <https://www.danshapiro.com/blog/2026/01/the-five-levels-from-spicy-autocomplete-to-the-software-factory/> — Dan Shapiro《The Five Levels: from Spicy Autocomplete to the Dark Factory》(2026-01-23)——⭐ 借 **NHTSA 自动驾驶分级**建的五级框架，**Level 5 = Dark Factory**（规格进、软件出，无人参与）；Level 4 = "开发者变成写规格、12 小时后查测试的 PM"
