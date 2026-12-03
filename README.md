# win-vps-config

把一台 Windows VPS 配置成多人远程桌面服务器的交互式 PowerShell 脚本，目标是多人远程桌面的使用体验和安全性。

## 支持的系统

| | Windows Server 2025 (Desktop Experience) | Windows 11 24H2（含 Enterprise LTSC 2024） |
| --- | --- | --- |
| 镜像语言 | en-US、zh-CN | en-US、zh-CN |
| 同时在线 | 最多 2 人 | 1 人（后登录的用户会把前一个会话断开） |
| OpenSSH Server | 系统自带，脚本只负责启用 | 脚本从 Windows Update 安装可选功能 |
| 内存压缩 | 默认关闭，脚本启用 | 默认已开，脚本跳过 |
| 服务器管理器 | 禁止随登录自动打开 | 不存在，跳过 |

- **不依赖显示语言**：系统相关的判断都用 SID、GUID、防火墙资源 ID 和数值，不解析任何本地化的命令输出。
- **zh-CN 镜像**：菜单 1 检测到系统已是简体中文时直接跳过。
- **en-US 镜像**：脚本的界面是中文。在传统控制台里启动时，脚本会把输出代码页切到 936 以便显示中文；
  如果仍是方块，请改在 Windows Terminal 里运行，或通过 SSH 运行。
- 其他版本（Windows Server 2022、Windows 10 等）启动时会提示并询问是否继续；菜单 1 需要
  Windows Server 2025 或 Windows 11 22H2 及以上版本。

## 使用

在目标机器上以管理员身份运行（脚本会自动请求提权）：

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-RdpServer.ps1
```

菜单中每一项都可以单独执行、重复执行；`A` 依次执行 1–8。除"SSH 公钥"和"新增用户"外，各步骤都按
内置默认值直接执行，不逐项询问；Server 默认已经满足的配置会被检测到并跳过。

| 菜单 | 内容 | 需要输入 |
| --- | --- | --- |
| 1 | 安装中文语言包，将系统/欢迎屏幕/新用户默认的显示语言、区域格式、系统区域改为 zh-CN，并默认使用中文输入法（保留英文键盘为第二输入法） | 否 |
| 2 | 启用 RDP，端口改为 13389，确保 NLA + TLS 和连接保活，添加防火墙规则 | 否 |
| 3 | 关闭账户锁定和密码过期，安装按来源 IP 自动封禁的守护 | 否 |
| 4 | 启用 OpenSSH Server（没有则先安装），端口改为 10022，默认 Shell 设为 PowerShell | 可粘贴管理员公钥，并选择是否禁用密码登录 |
| 5 | 新增用户，加入 Remote Desktop Users（以及 OpenSSH Users，如果系统里有） | 用户名、密码、是否管理员 |
| 6 | 固定分页文件、启用内存压缩、禁用 6 个无用后台服务、服务器管理器不自启、限制 Defender 扫描 CPU | 否 |
| 7 | Edge 组策略：关闭广告、推荐、推广和数据上报；禁用启动加速与后台常驻，标签页休眠 | 否 |
| 8 | 确保防火墙启用并默认拒绝入站，关闭 SMB/网络发现入站规则，切换到高性能电源计划 | 否 |
| B | 查看封禁列表 / 解封 IP | 要解封的 IP |
| R | 撤回：与首次运行时记录的原始配置逐项比对，逐条恢复 | 要撤回的编号 |
| S | 查看当前状态 | 否 |

## 默认值

端口、封禁参数和白名单写在脚本开头"可调默认值"一节，要改直接改那里：

- RDP 端口 13389，SSH 端口 10022。
- IP 封禁：同一来源 30 分钟内登录失败 6 次，封禁 24 小时；白名单只含本机和内网段。
- 分页文件：初始 = 物理内存（2–16 GB），最大 = 2 倍物理内存（4–32 GB），系统盘至少留 8 GB。

封禁守护安装在 `C:\Program Files\ServerGuard`，由计划任务 `ServerGuard` 每分钟运行一次。安装后的参数
和白名单在该目录的 `config.json` 里，可以直接编辑（例如加入自己的固定 IP）；重复执行菜单 3 不会覆盖它。

## 原始配置与撤回

脚本首次运行时（在做任何改动之前）会把它会修改的每一项的当前值记录到
`C:\Program Files\ServerSetup\baseline.json`，之后不再覆盖。菜单 `R` 列出当前值与原始值不同的项目，
输入编号即可逐条恢复。

- **不在撤回范围内**：语言（在"设置 > 时间和语言"里改回）和新建的用户（手动删除）。
- 撤回 RDP 端口、分页文件、内存压缩、后台服务后需要重启才生效。
- 脚本创建的防火墙规则要在对应端口不再使用之后才能撤回，否则会被保留并提示。
- 想重新以当前状态作为原始配置，删除 `C:\Program Files\ServerSetup` 后重新运行脚本。

## 注意

- **先放行端口再重启**：RDP 端口改动要重启系统才生效；重启前先在 VPS 服务商的安全组 / 防火墙上放行
  13389（TCP+UDP）和 10022（TCP），否则重启后连不进来。
- **并发会话**：Windows Server 默认最多 2 人同时在线，Windows 11 只有 1 人。脚本不安装 RD 会话主机角色，
  也不修改系统文件去突破这个限制；需要更多并发时，请在 Windows Server 上自行安装该角色并购买 RDS CAL。
- **账户不再锁定**：防爆破依靠 IP 封禁，请为所有账户使用强密码。自己输错密码过多也会被封，
  届时从 VPS 服务商的控制台登录，用菜单 B 解封。
- 语言包（以及 Windows 11 上的 OpenSSH Server）需要本机能访问 Windows Update。
- `Setup-RdpServer.ps1` 与 `Setup-RdpServer.Tests.ps1` 必须保持 UTF-8 with BOM + CRLF，否则 Windows PowerShell 5.1 会把中文读成乱码。

## 测试

[Setup-RdpServer.Tests.ps1](Setup-RdpServer.Tests.ps1) 基于 Pester 3.4+，覆盖文件编码（UTF-8 with BOM / CRLF）、语法解析、撤回闭环和
`ServerGuard` 守护行为。在 Windows 上运行：

```powershell
Invoke-Pester -Path .\Setup-RdpServer.Tests.ps1 -PassThru
```
