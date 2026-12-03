# win-vps-config

把 **Windows Server 2025 Standard (Desktop Experience)** 的 VPS 配置成多人远程桌面服务器的交互式
PowerShell 脚本，目标是多人远程桌面的使用体验和安全性。

## 使用

在目标机器上以管理员身份运行（脚本会自动请求提权）：

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-RdpServer.ps1
```

菜单中每一项都可以单独执行、重复执行；`A` 依次执行 1–9。Server 默认已经满足的配置
（NLA、密码复杂度、登录失败审核、防火墙基线等）会被检测到并跳过，不重复写入。

| 菜单 | 内容 |
| --- | --- |
| 1 | 安装中文语言包，将系统/欢迎屏幕/新用户/已有用户的显示语言、区域格式、系统区域改为 zh-CN，并默认使用中文输入法（保留英文键盘为第二输入法） |
| 2 | 启用 RDP，端口改为 13389，NLA + TLS，防火墙原地更新放行规则（可限制来源 IP），空闲断开与断开后注销 |
| 3 | 多用户会话：安装 RD 会话主机角色，配置 RDS 授权模式和授权服务器 |
| 4 | 关闭账户锁定，改为按来源 IP 自动封禁（RDP + SSH）；密码最小长度 (8–20) 与复杂度策略 |
| 5 | 启用系统自带的 OpenSSH Server，端口改为 10022，可选限制来源 IP 与公钥登录 |
| 6 | 新增用户并加入 Remote Desktop Users（可选加入 OpenSSH Users） |
| 7 | 内存与系统占用：固定分页文件、内存压缩、禁用无用后台服务（含按用户服务实例）、服务器管理器不自启、限制 Defender 扫描 CPU |
| 8 | 浏览器：Edge / Chrome 组策略，关闭广告、推荐、推广和后台常驻 |
| 9 | 其他调优：防火墙基线、关闭 SMB/网络发现入站、允许 ping、更新重启时段、高性能电源计划 |
| B | 查看封禁列表 / 解封 IP |
| R | 撤回：与首次运行时记录的原始配置逐项比对，逐条恢复 |
| S | 查看当前状态 |

## 安全与防爆破

- **防火墙来源限制与防误锁**：
  - 菜单 2 / 5 的防火墙规则已存在时原地更新，避免先删后建产生放行空窗；重复运行默认回车保留现有来源限制（含自定义的防火墙地址表达式如 `LocalSubnet`、IP 范围等），输入 `*` 清空为任意来源。
  - 当改用非默认端口（3389 / 22）或设置了来源 IP 限制时，会自动禁用系统内置的全放开规则。
  - 防误锁检查和白名单提示仅从当前已认证会话读取服务端记录的真实对端 IP（SSH 取 `$env:SSH_CLIENT`，RDP 从 `LocalSessionManager/Operational` 事件 21/25 按当前会话 ID 过滤读取，不受 NAT 内网自报地址或公网爆破连接干扰）。
- **IP 自动封禁守护 (`ServerGuard`)**：
  - 汇总 Security 4625、RdpCoreTS 140 和 OpenSSH 日志中的失败尝试（不计入 `Failed publickey`，避免多密钥的正常 SSH 用户被误封），按每条防火墙规则最多 500 个 IP 分片封禁；手动解封后会自动豁免窗口内的历史记录。
  - 菜单 4 提议把当前会话 IP 加入白名单时默认选 `N`（需显式确认），避免误把临时 IP 加入永不封禁列表。
- **密码最小长度 15–20**：当设置的最小长度超过 14 位时，脚本会自动启用 `RelaxMinimumPasswordLengthLimits` 并在写入后回读校验实际生效值。

## 多用户并发

Windows Server 默认处于"管理远程桌面"模式，最多 2 个并发会话，无需额外授权。超过 2 人同时在线需要
安装 RD 会话主机角色（菜单 3），并为每个用户或设备购买 RDS CAL；未配置授权服务器时有 120 天宽限期。
未加入域的独立服务器请使用"按设备"授权模式。授权服务器的激活和 CAL 安装需在"RD 授权管理器"中手动完成。

## 内存与系统占用

- **分页文件**：默认建议初始 = 物理内存（2–16 GB），最大 = 2 倍物理内存（4–32 GB），并保证系统盘至少留 8 GB。
- **内存压缩**：Server 默认关闭，脚本可启用（用少量 CPU 换内存）。
- **后台服务**：只处理占用明显的几项——遥测 (DiagTrack)、地图 (MapsBroker)，以及每登录一个用户就多启动
  一份的邮件/联系人同步类"按用户服务"（同时通过服务管理器和通配注册表项更新已有用户实例）。Print Spooler 单独询问，默认不动。
- **会话超时**（菜单 2）：断开但未注销的会话是多人场景下内存的最大占用者，可按需设置自动注销时间。

## 原始配置与撤回

脚本首次运行时（在做任何改动之前）会把它可能修改的每一项的当前值记录到
`C:\Program Files\ServerSetup\baseline.json`，之后不再覆盖（新增的撤回字段与旧版 `baseline.json` 保持向后兼容）。同目录下还有两份系统原生格式的完整导出
（`secpol-original.inf`、`auditpol-original.csv`）供人工查阅。

菜单 `R` 列出当前值与原始值不同的项目，输入编号即可逐条恢复，覆盖脚本做的全部改动。

- 撤回 RDP / SSH 端口时会保留当前已有的来源 IP 限制；存在来源限制时不会重新启用系统内置的 3389 全放开规则。
- 若原始状态下 `sshd` 未运行且不存在 `sshd_config`，撤回 `sshd_config` 时会同时恢复 `sshd` 原启动方式并移除 `SrvSetup-SSH-TCP` 规则，避免重启后暴露默认 22 端口。
- 当密码最小长度仍大于 14 位时，需先撤回"密码策略"一项，才能撤回"放宽最小密码长度上限"。
- 欢迎屏幕/新用户的语言只能通过"把当前用户的设置复制过去"恢复，需先撤回当前用户的语言项。
- 撤回"新增用户"只删除账户，不删除 `C:\Users` 下的个人文件夹。
- 想重新以当前状态作为原始配置，删除 `C:\Program Files\ServerSetup` 后重新运行脚本。

## 测试

仓库包含基于 Pester 3.4+ 的自动化测试套件 [Setup-RdpServer.Tests.ps1](Setup-RdpServer.Tests.ps1)，覆盖文件编码（UTF-8 with BOM / CRLF）、AST 语法、IP/CIDR 工具函数、防火墙/服务/撤回逻辑及 `ServerGuard` 守护行为：

```powershell
Invoke-Pester -Path .\Setup-RdpServer.Tests.ps1 -PassThru
```

## 注意

- 改端口前，先在 VPS 服务商的安全组 / 防火墙上放行新端口（RDP 为 TCP+UDP）。
- 语言包需要本机能访问 Windows Update。
- IP 封禁守护安装在 `C:\Program Files\ServerGuard`，由计划任务 `ServerGuard` 每分钟运行一次；
  阈值、窗口、封禁时长和白名单在同目录的 `config.json` 中。
- `Setup-RdpServer.ps1` 与 `Setup-RdpServer.Tests.ps1` 必须保持 UTF-8 with BOM + CRLF，否则 Windows PowerShell 5.1 会把中文读成乱码。
