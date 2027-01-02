# Explainer Video — 133 种 YouTube 爆款风格模板

> 学习笔记 · 调研时间 2027-01-03
> 来源：GitHub doorlessai/explainer-video
> URL: https://github.com/doorlessai/explainer-video
> License: MIT · Stars: 8,876

## 一句话定位

Explainer Video 是一个 Claude Code / Codex / Cursor skill，用纯 Three.js + Canvas 代码复刻 100+ 爆款 YouTube 3D 动画频道的视觉风格，$0 AI 视频成本。133 个确定性模板（100+ 灵感来自 Vox、Kurzgesagt、Fern、3Blue1Brown 等顶级频道 + 33 个 SaaS 3D 发布/CLI 演示/Shorts），本地渲染 crisp 1080p MP4，含语音、字幕和音效。

## 核心特性

| 特性 | 说明 |
|------|------|
| 模板数量 | 133 个（100+ YouTube 风格 + 33 个产品发布/Shorts） |
| 渲染方式 | 纯 Three.js + WebGL + Canvas，确定性代码，无 AI hallucination |
| 输出 | 1080p MP4，含语音、字幕、音效 |
| 成本 | $0 API 费用（无付费图片/视频 API） |
| 平台 | Claude Code / OpenAI Codex / Google Antigravity / Cursor |
| 文本准确度 | crisp programmatic text（无 AI 视频的乱码/幻觉数字） |
| 安装 | `npx skills add doorlessai/explainer-video` |

## 为什么用 Explainer Video

| 方案 | 文本准确度 | 成本/视频 | 风格库 |
|------|-----------|----------|--------|
| AI 视频模型（Sora/Runway/Kling） | 乱码/幻觉数字/图表 | $5-30（抽卡重试） | 不可预测，改一个字就要重滚 |
| 从零编码（Remotion/Manim） | crisp programmatic text | $0 | 手动搭建场景/相机，耗时 |
| **Explainer Video** | crisp 1080p 3D + Canvas + 自动重叠 QA | **$0 API** | 1 prompt 从 100+ 战斗测试风格中选 |

## 风格库（部分）

| 风格 | 灵感来源 | 订阅数 |
|------|---------|--------|
| Desktop Stickman Animation | @alanbecker | 30M |
| Flat Vector Science Cosmos | @kurzgesagt | 25.9M |
| Storybook Paper-Cut Animation | @TEDEd | 21M |
| Editorial Halftone & Relief Map | @Vox | 12.7M |
| 3D Neural & Math Matrix | @3blue1brown | 8.83M |
| 3D Geopolitical Map & Globe | @johnnyharris | 6.4M |
| Dark Minimalist Mystery Dossier | @LEMMiNO | 5.8M |
| 3D Isometric Crime Scene | @fern-tv | 5.77M |
| 3D Engineering Cutaway | @JaredOwen | 4.45M |
| 3D Subsea & Orbital Network | @neoexplains | 3.05M |
| 3D Microchip & Silicon Cutaway | @BranchEducation | 2.78M |
| 3D City-Scale Size Comparison | @MetaBallStudios | 1.98M |

## 快速开始

### 安装

```bash
# 通过 coding agent 安装
# 发送 prompt: "Help me install https://github.com/doorlessai/explainer-video — clone it, run npm install, connect skills/explainer-video, and read SKILL.md."

# 或通过 skills.sh 一键安装
npx skills add doorlessai/explainer-video
```

### 使用

```
Using explainer-video, create a 25-second 16:9 film in the wealth-scale-skyscraper style comparing $1M vs $1B in physical height, with narration, captions, Foley, and -14 LUFS 1080p MP4 output.
```

```
Using explainer-video, read the core highlights of my project and direct a 20-second 16:9 3D product launch film in the saas-spatial-tour or macbook-3d-showcase style.
```

## 对我们的启示

1. **视频内容生产**：用纯代码复刻爆款 YouTube 风格，成本为零
2. **营销视频**：SaaS 产品发布视频可以用 3D 风格模板
3. **教育内容**：数据可视化动画（3Blue1Brown 风格）适合技术科普
4. **Skill 生态**：作为 Claude Code skill 安装，与我们的 agent 工作流兼容
5. **$0 成本**：相比 AI 视频模型的 $5-30/视频，完全免费

## 赞助商

- **Renoise**：Make AI videos without leaving Claude Code or Codex
- **OpenSpeaker**：多提供商 AI 配音 API

## 参考链接

- GitHub: https://github.com/doorlessai/explainer-video
- 在线预览: https://doorlessai.github.io/explainer-video/ (100+ 风格实时预览)
- 安装: `npx skills add doorlessai/explainer-video`