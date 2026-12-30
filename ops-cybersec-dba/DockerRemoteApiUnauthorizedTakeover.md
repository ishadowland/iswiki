# DockerRemoteApiUnauthorizedTakeover — Docker Remote API 未授权接管排查与加固

> 学习笔记 · 调研时间 2026-12-28
> 来源：微信公众号「望安楼」《Docker Remote API 未授权接管排查》
> URL: https://mp.weixin.qq.com/s/gwCJp4aWb-dLcwDiMyaZyg
> 环境：Ubuntu 22.04 · Docker 24 · 10.0.6.25 · 事件类型：未授权/Docker

## 一句话定位

Docker Remote API（2375 端口）无 TLS 认证时等同于宿主机 root 权限。攻击者通过挂载宿主机根目录启动特权容器、写入 SSH 公钥，即可完整接管宿主。这是云上主机被批量植入挖矿（TeamTNT 家族）的头号入口。

## 攻击链

```
2375 端口对外暴露（dockerd -H tcp://0.0.0.0:2375）
  ↓
攻击者 POST /containers/create + bind /:host（挂载宿主机根目录）
  ↓
特权容器内写入 /root/.ssh/authorized_keys（陌生公钥）
  ↓
攻击者 SSH 登录宿主机 → 完整接管
  ↓
落地挖矿容器（xig/xmr 类）常驻运行
```

## 排查速查表

| 排查项 | 结论 | 判断依据 |
|--------|------|---------|
| 暴露端口 | 2375（dockerd -H tcp://0.0.0.0:2375） | 资产测绘 |
| 攻击动作 | POST /containers/create + bind /:host | API 日志 |
| 接管痕迹 | /root/.ssh/authorized_keys 新增陌生公钥 | 文件系统 |
| 落地结果 | xig/xmr 类挖矿容器 | docker ps |

## 分步排查

### 1. 确认 2375 暴露

```bash
ss -tlnp | grep 2375
ps aux | grep dockerd
```

**关键输出**：`tcp 0.0.0.0:2375 LISTEN` + `dockerd -H tcp://0.0.0.0:2375 -H unix:///var/run/docker.sock`

**结论**：dockerd 以 0.0.0.0:2375 对外监听且无 TLS——Remote API 完全未授权。

### 2. 排查接管痕迹

```bash
cat /root/.ssh/authorized_keys
docker ps -a | head -5
```

**关键输出**：`ssh-rsa AAAAB3Nza... miner@xig`（陌生公钥）+ 一次性特权容器（exited 状态）

**结论**：宿主机被写入陌生公钥；存在一次性特权容器——已实际接管。

### 3. 排查挖矿容器

```bash
docker ps --format '{{.Names}} {{.Image}} {{.Status}}'
```

**关键输出**：`sys-updater xigminer:latest Up 3 hours`

**结论**：陌生镜像容器在运行——挖矿载荷。

## 处置步骤

### 1. 清理挖矿容器与公钥

```bash
docker rm -f sys-updater
sed -i '/miner@xig/d' /root/.ssh/authorized_keys
```

**结论**：容器与宿主侧痕迹同步清理。

### 2. 关闭对外 2375

```bash
# dockerd: remove -H tcp:// config, switch to unix socket
systemctl restart docker
```

**结论**：生产环境禁用 tcp 暴露，管理走 unix socket/TLS。

### 3. 宿主机安全复核

```bash
lastb | head -5
ps aux | grep -i xig
```

**结论**：接管发生在容器层，宿主复核确认无残留。

## 加固建议

1. **Docker Remote API 默认关闭**（禁 `-H tcp://0.0.0.0`）
2. **确需远程管理走 TLS 双向认证或 SSH 隧道**
3. **2375/2376/2377 纳入资产测绘告警清单**
4. **容器运行时白名单**（陌生镜像拉取告警）
5. **宿主 authorized_keys 与 crontab 基线监控**

## 问题确认（靶场校验）

- 被暴露的管理端口：2375
- 攻击者接管宿主的关键动作：POST /containers/create + bind /:host（挂载宿主机根目录写入 SSH 公钥）
- 植入的公钥注释：miner@xig
- 挖矿容器名与镜像：sys-updater / xigminer:latest
- 根本修复：关闭 TCP 暴露，管理走 unix socket/TLS

## 跟我们的关系

- **容器安全基线**：生产环境 Docker daemon 不应对外暴露 2375/2376
- **资产测绘告警**：端口 2375/2376/2377 应纳入日常扫描
- **应急响应 SOP**：接管痕迹排查三步法（端口暴露 → authorized_keys → docker ps）
- **TeamTNT 家族**：此攻击链是云上主机被批量植入挖矿的头号入口

## 参考链接

- 原文：https://mp.weixin.qq.com/s/gwCJp4aWb-dLcwDiMyaZyg
- 望安楼平台：wanganlou.com