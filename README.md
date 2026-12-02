# win-desktop-to-server

把 Windows 11 LTSC (en-US) 配置成面向公网的远程桌面服务器的交互式 PowerShell 脚本。

## 使用

在目标机器上以管理员身份运行（脚本会自动请求提权）：

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-RdpServer.ps1
```

菜单中每一项都可以单独执行、重复执行；`A` 依次执行 1~6。

| 菜单 | 内容 |
| --- | --- |
| 1 | 安装中文语言包，系统/欢迎屏幕/新用户/已有用户的显示语言、区域格式、系统区域改为 zh-CN |
| 2 | 启用 RDP，端口改为 13389，强制 NLA + TLS，防火墙放行（可限制来源 IP），取消连接数上限 |
| 3 | 关闭账户锁定，改为按来源 IP 自动封禁；密码长度/复杂度策略；登录审核 |
| 4 | 安装 OpenSSH Server，端口改为 10022，可选公钥登录 |
| 5 | 新增用户并加入 Remote Desktop Users |
| 6 | 禁用睡眠/休眠，防火墙基线，关闭 SMB/网络发现入站，更新重启时段 |
| 7 | 查看封禁列表 / 解封 IP |
| R | 撤回：与首次运行时记录的原始配置逐项比对，逐条恢复 |

## 原始配置与撤回

脚本首次运行时（在做任何改动之前）会把它可能修改的每一项的当前值记录到
`C:\Program Files\ServerSetup\baseline.json`，之后不再覆盖。同目录下还有两份系统原生格式的完整导出
（`secpol-original.inf`、`auditpol-original.csv`）供人工查阅。

菜单 `R` 列出当前值与原始值不同的项目，输入编号即可逐条恢复，包括：RDP 开关/端口/安全层/会话策略、
账户锁定与密码策略、登录审核、IP 封禁守护、OpenSSH 的安装与配置、首次运行后新增的用户和组成员、
脚本创建的防火墙规则、内置防火墙规则状态、电源设置、更新时段，以及各项语言设置。

- 欢迎屏幕/新用户的语言只能通过"把当前用户的设置复制过去"恢复，需先撤回当前用户的语言项。
- 撤回"新增用户"只删除账户，不删除 `C:\Users` 下的个人文件夹。
- 想重新以当前状态作为原始配置，删除 `C:\Program Files\ServerSetup` 后重新运行脚本。

## 注意

- 改端口前，先在云厂商安全组 / 路由器上放行新端口（RDP 为 TCP+UDP）。
- 语言包和 OpenSSH Server 需要本机能访问 Windows Update。
- IP 封禁守护安装在 `C:\Program Files\ServerGuard`，由计划任务 `ServerGuard` 每分钟运行一次；
  阈值、窗口、封禁时长和白名单在同目录的 `config.json` 中。
- 多用户同时在线：脚本会取消连接数上限、让每个用户各有一个会话，菜单 S 会显示系统版本
  (EditionID) 和远程桌面授权策略。能否真正并发由系统版本的授权决定，脚本不会修改 `termsrv.dll`。
- `Setup-RdpServer.ps1` 必须保持 UTF-8 with BOM 编码，否则 Windows PowerShell 5.1 会把中文读成乱码。
