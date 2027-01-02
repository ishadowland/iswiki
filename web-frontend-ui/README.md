# 🌐 Web 前端 / UI 库 / 前端可观测

> Web 前端组件库 / 互动教室 / 地图 / 3D 编辑器 / Google MediaPipe / DeepMind WeatherNext / Three.js / WebGPU 案例

---

## 索引

| 文档 | 描述 |
|------|------|
| [agoraFlat](agoraFlat.md)
| [fileViewer](fileViewer.md) | 纯前端浏览器内文件预览组件库:275 个扩展名 / 47 条管线,Worker + WASM + 随包字体,资产全可自托管(政企内网离线可用)。⚠️ 实核:文章四个核心数字精确命中,但漏了 **high-fidelity 只占 51 个扩展名**(216 个仅"结构可读")、**`@file-viewer/ppt` 内置水印需商业授权**、**bus factor ≈ 1**;实测 core 2.5 MB vs web-full 107.5 MB,生产应走 core + 按需 preset。 |
| [animeJs](animeJs.md)
| [artemis-art-direction](artemis-art-direction.md)
| [artemis-redradman](artemis-redradman.md)
| [humanAtlas](humanAtlas.md)
| [kage](kage.md)
| [Kenney](Kenney.md) | 老牌游戏素材站（CC0 全站公有领域，免费商用无需署名）：数千个 2D/3D 模型、UI 组件、图标，画风统一，Asset Forge 无代码 3D 生成器。网页小游戏首选。 |
| [mapcn](mapcn.md)
| [mediaPipeTasksVision](mediaPipeTasksVision.md)
| [nova3d](nova3d.md)
| [ZzFX](ZzFX.md) | 极轻量 JS 音效生成器（< 1KB）：20 参数实时合成吃金币/跳跃/爆炸/升级等复古音效，纯代码无音频文件依赖，MIT 许可，支持 Web/Playdate/npm。Game Jam 首选。 |
| [odometer](odometer.md)
| [pascalEditor](pascalEditor.md)
| [portPilot](portPilot.md) | ⚠️ 用户给的 `agentthink/port-pilot` 实为上游 `jerry-token/serialbot`(SerialBot)的**再发布快照**:tree hash 完全一致、`diff -rq` 零差异,但**非 GitHub fork**、单 commit、落后上游 **85 个 commit**。⭐ 快照**冻结了 2 个已修漏洞**(`url 2.5.8` / `cookie 0.18.2`,cargo-deny 直接红)。附 4 步镜像判定 + tree 对拍脚本。上游本体 = 给 AI 用的硬件验证闭环:MCP 17 工具 + `Guard` 逐次人工审批 + token/loopback/Host/Origin 四道锁。 |
| [scDatav](scDatav.md)
| [shinjukuIndoorThreejsDemo](shinjukuIndoorThreejsDemo.md)
| [stadiView](stadiView.md)
| [three-screen-lab](three-screen-lab.md) | 七个可视化大屏(风电 / 工厂 / 人口 / 巡检 / 农业 / 工业 / 园区)的作品集框架深度审计:注册表驱动构建 + 内容哈希离线单文件 + SHA-256 素材溯源。⚠️ 6 项 P0/P1 缺陷(CI 分支 `master`≠`main` 致部署永不触发 / factory+population+inspection 三屏完全不遵守仓库自定的 `VizLabRuntime` 契约 / 人口页配置声明 1920×1080 实际渲染 2160×1200 / 真实七普数据标 2022 年且无演示标注 / 台湾港澳选区后永久变暗 / 巡检页三个指标共用 `56,797`);4 个 Playwright 失败均为字体度量环境差异非功能缺陷;**92% 素材可逐字节重建,仅 5 张装饰 PNG 不可重建且走"生成物/所有者授权"非标准 OSS 许可**。 |
| [threeui](threeui.md)
| [tripo](tripo.md)
| [vgpu](vgpu.md)
| [weatherNext](weatherNext.md)

**共 21 个文档**。