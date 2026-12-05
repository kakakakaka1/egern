# Egern NAS 动态白名单插件

配合 NAS 上的 `nftables` 防火墙（`dyn_whitelist_v4` / `dyn_whitelist_v6`）与零依赖守护进程 `nas-ip-knock`，实现手机在非家里内网时自动将当前 **CN 出口 IP** 加入 NAS 全端口白名单、换 IP 自动删旧保新、回家自动回收、以及通过 Egern 小组件或脚本查看 NAS 白名单。

## Egern 导入方式

1. 打开 Egern → **工具（Tools）→ 模块（Modules）→ 右上角 `+`**
2. 粘贴模块链接：
   ```text
   https://raw.githubusercontent.com/kakakakaka1/egern/main/egern/nas-whitelist.yaml
   ```
3. 导入后点击该模块进入设置页，模块已通过 `env_schema` 自动生成可视化表单（无需手动输入变量名），直接填写/开关即可：
   - **API 签名密钥（必填）**：NAS `/etc/nas-ip-knock/config.json` 中的 `secret`
   - **家里 Wi-Fi 名称 (SSID)**：多个用英文逗号分隔，如 `MyHome,MyHome_5G`（留空也会自动通过局域网探活判断）
   - **设备标识**（默认 `iphone`）、**主/备/内网接口地址**、**回家自动回收外网 IP**（开关）、**变更时发送通知**（开关）均可直接在界面里修改。

## 查看 NAS 白名单

- **桌面 / 锁屏小组件**：在 Egern 的 **Widget Gallery → Module Widgets** 找到「NAS 白名单」，添加到主屏幕或锁屏即可实时查看。
- **手动触发并弹窗**：在 Egern **工具 → 脚本（Scripts）** 中点击运行「NAS白名单-手动同步与查看」。
- **NAS 命令行**：SSH 登录 NAS 运行 `/root/nft.sh status`。

## 目录结构

- `egern/nas-whitelist.yaml` — Egern 模块配置文件
- `egern/nas-knock.js` — 切网自动同步 / 定时兜底 / 回家回收 / 手动查看脚本
- `egern/nas-widget.js` — Egern 原生小组件脚本
- `server/nas_ip_knock.py` — NAS 端零依赖 Python 3 认证守护进程
- `server/nas-ip-knock.service` — systemd 服务文件
