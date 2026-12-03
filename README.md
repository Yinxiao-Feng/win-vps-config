# win-vps-config

把 **Windows Server 2025 Standard (Desktop Experience)** 的 VPS 配置成多人远程桌面服务器的交互式
PowerShell 脚本，目标是多人远程桌面的使用体验和安全性。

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
| 4 | 启用系统自带的 OpenSSH Server，端口改为 10022，默认 Shell 设为 PowerShell | 可粘贴管理员公钥，并选择是否禁用密码登录 |
| 5 | 新增用户，加入 Remote Desktop Users 和 OpenSSH Users | 用户名、密码、是否管理员 |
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
- **并发会话**：Windows Server 默认最多 2 人同时在线。脚本不安装 RD 会话主机角色；需要更多并发时
  请自行安装该角色并购买 RDS CAL。
- **账户不再锁定**：防爆破依靠 IP 封禁，请为所有账户使用强密码。自己输错密码过多也会被封，
  届时从 VPS 服务商的控制台登录，用菜单 B 解封。
- 语言包需要本机能访问 Windows Update。
- `Setup-RdpServer.ps1` 与 `Setup-RdpServer.Tests.ps1` 必须保持 UTF-8 with BOM + CRLF，否则 Windows PowerShell 5.1 会把中文读成乱码。

## 测试

[Setup-RdpServer.Tests.ps1](Setup-RdpServer.Tests.ps1) 基于 Pester 3.4+，覆盖文件编码（UTF-8 with BOM / CRLF）、语法解析、撤回闭环和
`ServerGuard` 守护行为。在 Windows 上运行：

```powershell
Invoke-Pester -Path .\Setup-RdpServer.Tests.ps1 -PassThru
```
