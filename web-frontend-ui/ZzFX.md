# ZzFX — 极轻量 JS 音效生成器

> 学习笔记 · 调研时间 2027-01-02
> 来源：GitHub KilledByAPixel/ZzFX
> URL: https://github.com/KilledByAPixel/ZzFX
> License: MIT · Stars: 922

## 一句话定位

ZzFX 是一个极轻量的 JavaScript 音效合成器，压缩后不到 1KB，无需任何音频文件。通过一行数字参数即可实时合成吃金币、跳跃、爆炸、升级等复古音效。纯代码一把梭，完全不用操心音频文件加载失败的问题。

## 核心特性

| 特性 | 说明 |
|------|------|
| 体积极小 | 压缩后 < 1KB（ZzFX Micro ~400 bytes） |
| 零依赖 | 独立运行，无外部库 |
| 20 个参数 | 音量、频率、包络、颤音、滑音、噪声等全可调 |
| 跨浏览器 | 兼容几乎所有现代浏览器 |
| 快速 | 预生成音频缓冲，后续播放零延迟 |
| MIT 许可 | 可用于任何项目，包括商业 |

## 使用方式

### 基础用法

```js
import { ZZFX, zzfx } from './ZzFX.js';
zzfx(...[,,,,.1,,,,9]);  // 播放一个音效
```

### ZzFX Micro（~400 bytes，单文件）

```js
// 粘贴 ZzFXMicro.min.js 代码，然后：
zzfx(...[,,925,.04,.3,.6,1,.3,,6.27,-184,.09,.17]); // Game Over
zzfx(...[,,537,.02,.02,.22,1,1.59,-6.98,4.97]);     // Heart
zzfx(...[1.5,.8,270,,.1,,1,1.5,,,,,,,,.1,.01]);        // Piano
zzfx(...[,,129,.01,,.15,,,,,,,,5]);                    // Drum
```

### 参数说明（20 个）

```
zzfx(volume, randomness, frequency, attack, sustain, release,
     shape, shapeCurve, slide, deltaSlide, pitchJump, pitchJumpTime,
     repeatTime, noise, modulation, bitCrush, delay, sustainVolume,
     decay, tremolo)
```

## 为什么用 ZzFX

1. **代码驱动音效**：一行代码添加/修改音效，无需管理音频文件
2. **轻量**：无音频文件 = 更快的下载速度
3. **原型开发**：理想的占位音效
4. **Game Jam**： size-limited 竞赛的最小开销
5. **不仅限于游戏**：任何网站都可以增强音效

## ZzFX Music

ZzFX 现已支持音乐播放，通过 **ZzFXM**（Keith Clark 开发）：
- 超小播放器和歌曲
- 兼容 NoteCraft 导出
- 可在 ZzFX Sound Designer 中试听

## ZzFX Sound Designer

官方 Web 应用，用于制作新音效：
- 随机音效生成（从预设）
- 音效管理（自动保存、重命名、收藏）
- 音效可视化（播放时查看波形）
- 分享（粘贴 zzfx 代码加载）
- 导出/导入（拖放支持）
- 离线播放（保存为 .wav 文件）

## 平台支持

- **Web 浏览器**：所有现代浏览器（Web Audio API）
- **Playdate 便携游戏机**：已移植
- **Node.js**：可通过 npm 安装 `npm install zzfx`

## 使用 ZzFX 的游戏（部分）

Space Huggers / Driven Wild / Clawstrike / Cat Survivors / Triska the Ninja Cat / Black Cat Squadron / Kuro Neko Market / The Way of the Dodo / Squad 13 / Coup Ahoo / Bubble Burst / Packabunchas / Galaxy Rider / The Adventures of Captain Callisto / Welcome to Space / Bogus Roads / NoteCraft / The Wandering Wraith / Bounce Back / Hue Jumper / Bubba's Back Room / Backstabber Hero / Spendotron: 2019 / Dioretsa / Back 2 Back / Quick Wins / Back Relax / Back To The Island / Backspace It / Back To The Stars / Can't Get Back / Letchworth Village / Noegnud / Sausage Redemption / Marshmallow Sky / Big Champ / Edge Not Found / Stolen Sword

## 对比

| 方案 | 体积 | 音频文件 | 灵活性 | 适用场景 |
|------|------|---------|--------|---------|
| ZzFX | < 1KB | 无 | 20 参数 | 游戏/原型/Game Jam |
| Howler.js | ~10KB | 需要 | 高 | 需要真实音频 |
| Tone.js | ~100KB | 无 | 极高 | 音乐创作 |
| Web Audio API 原生 | 0 | 需要 | 极高 | 完全控制 |

## 对我们的启示

- **游戏开发**：替代 freesound.org 音效，一行代码生成所有 UI/游戏音效
- **Web 应用**：按钮点击、通知、加载完成等微交互音效
- **Game Jam**：size-limited 竞赛的首选方案
- **离线优先**：无音频文件依赖，完全离线运行

## 参考链接

- GitHub: https://github.com/KilledByAPixel/ZzFX
- Sound Designer: https://killedbyapixel.github.io/ZzFX/
- npm: `npm install zzfx`
- Playdate: https://play.date/ (portable console version available)