# AgriculturalCropDetectionDatasets — 14 个免费农业作物检测数据集（CV/AI）

> 学习笔记 · 调研时间 2026-12-26
> 来源：微信公众号「OpenCV与AI深度学习」《14个免费的农业作物检测数据集，适用CV与AI检测》
> URL: https://mp.weixin.qq.com/s/gwCJp4aWb-dLcwDiMyaZyg

## 一句话定位

面向农业计算机视觉的 14 个免费作物检测/分割数据集汇总，涵盖玉米、大豆、烟草、土豆、甜菜、卷心菜、萝卜、水稻、棉花等作物，全部 CC BY 4.0 授权，适合目标检测与实例分割模型训练。

## 为什么农业 AI 需要合适的训练数据

三个关键因素：

1. **飞行高度与 GSD（地面采样距离）**：不同高度采集的图像细节差异大。GSD 描述每个像素代表的地面面积。高分辨率训练的模型在低分辨率部署时表现可能不同。
2. **环境差异**：阳光、阴影、土壤颜色、灌溉条件、作物密度、生长阶段都会影响外观。狭窄条件下训练的模型部署时可能遇到困难。
3. **注释质量**：边界框用于检测/计数单个植物，分割掩码提供更详细的边界信息。注释格式取决于要解决的问题。

## 数据集获取渠道

- **Roboflow Universe**：托管涵盖农业在内的多领域公共 CV 数据集，可检查注释、应用预处理、生成增强训练版本
- 常见增强：旋转、翻转、裁剪、亮度调整、模糊、缩放
- 限制：缺少获取元数据（无人机高度、相机特性等）

## 14 个数据集速览

| # | 数据集 | 图片数 | 增强后 | 类别 | 分辨率 | 任务 | 授权 |
|---|--------|--------|--------|------|--------|------|------|
| 1 | 玉米/甜菜/向日葵检测 | 189 | — | 3 | 2-5mm GSD | 检测 | CC BY 4.0 |
| 2 | 大豆检测 | 5,389 | 12,907 | 1 | 1280×1280 | 检测 | CC BY 4.0 |
| 3 | 烟草与杂草检测 | 4,692 | 11,976 | 5 | — | 检测 | CC BY 4.0 |
| 4 | 土豆检测 | 1,680 | — | 5 | — | 检测 | CC BY 4.0 |
| 5 | 玉米检测 | 455 | 1,091 | 1 | — | 检测 | CC BY 4.0 |
| 6 | 土豆分割 | 1,441 | — | — | 640×640 | 分割 | CC BY 4.0 |
| 7 | 甜菜与杂草检测 | 724 | 1,954 | 2 | 416×416 | 检测 | CC BY 4.0 |
| 8 | 烟草检测（大注释量） | 662 | — | 1 | 640×640 | 检测 | CC BY 4.0 |
| 9 | 甜菜检测 | 624 | 1,684 | 1 | 416×416 | 检测 | CC BY 4.0 |
| 10 | 玉米检测（大） | 1,914 | 5,168 | 1 | 416×416 | 检测 | CC BY 4.0 |
| 11 | 土豆与杂草检测 | 400 | — | 5 | — | 检测 | CC BY 4.0 |
| 12 | 卷心菜和萝卜检测 | 323 | — | 3 | — | 检测 | CC BY 4.0 |
| 13 | 水稻苗检测 | 280 | — | 1 | — | 检测 | 待确认 |
| 14 | 棉花检测 | 71 | — | 1 | 640×640 | 检测 | CC BY 4.0 |

## 如何选择合适的农业数据集

1. **任务与注释格式匹配**：计数单个植物 → 对象检测；需要植物边界 → 分割掩码
2. **检查原始图片数量**：数千张增强图可能仅源自几百张照片，增强提升多样性但不创造新条件
3. **评估分辨率和采集条件**：飞行高度、GSD、相机视角、作物生长阶段
4. **寻找相关的背景变化**：土壤外观、光照、杂草、阴影、作物密度
5. **避免数据泄露**：按独立田地/采集环节/地点划分，同一源图像的增强版本不应同时出现在训练集和测试集
6. **验证授权**：数据集摘要中的许可证可能不涵盖底层图像的所有条件

## 跟我们的关系

- **农业 CV / 无人机监测**：数据集可直接用于 YOLO 等目标检测模型训练，支持作物计数、杂草识别、病害检测
- **Roboflow Universe**：可作为农业 CV 数据的统一入口，支持注释检查、预处理和增强
- **GSD 概念**：无人机图像采集时需关注地面采样距离，影响模型部署效果

## 参考链接

- 原文：https://mp.weixin.qq.com/s/gwCJp4aWb-dLcwDiMyaZyg
- Roboflow Universe：https://universe.roboflow.com
- 植物检测与计数研究：https://doi.org/10.1101/2021.04.27.441631
- 大豆检测：https://universe.roboflow.com/weed-data-soybean-2023/data_soybean_2023
- 烟草与杂草：https://universe.roboflow.com/nahian-ljdvh/crop_count-tjjve
- 土豆检测：https://universe.roboflow.com/universidad-rltbk/dataset_unificado_grupo1yluis_sinmodificar
- 玉米检测：https://universe.roboflow.com/thiago-orlando/train_yolo_bbox
- 土豆分割：https://universe.roboflow.com/qgis-cdke3/potato-2l2sf
- 甜菜与杂草：https://universe.roboflow.com/new-workspace-evkln/22_01_25_center_beet-chardon
- 烟草检测（大注释）：https://universe.roboflow.com/liu-jinhong/detection-tobacco
- 甜菜检测：https://universe.roboflow.com/new-workspace-evkln/22_02_09_faster_beet_last
- 玉米检测（大）：https://universe.roboflow.com/new-workspace-evkln/21_12_13__with_double_with_flou_without_herbs
- 土豆与杂草：https://universe.roboflow.com/transformer-dkslr/potatoes-weeds-dataset
- 卷心菜和萝卜：https://universe.roboflow.com/sensor-hq923/field_crop_20221006
- 水稻苗检测：https://universe.roboflow.com/jungwoong/rice-seedling-detection
- 棉花检测：https://universe.roboflow.com/west-texas-am-university/crop-r3m1m