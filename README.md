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
| 2 | 启用 RDP，端口改为 13389，强制 NLA + TLS，防火墙放行（可限制来源 IP） |
| 3 | 关闭账户锁定，改为按来源 IP 自动封禁；密码长度/复杂度策略；登录审核 |
| 4 | 安装 OpenSSH Server，端口改为 10022，可选公钥登录 |
| 5 | 新增用户并加入 Remote Desktop Users |
| 6 | 禁用睡眠/休眠，防火墙基线，关闭 SMB/网络发现入站，更新重启时段 |
| 7 | 查看封禁列表 / 解封 IP |

## 注意

- 改端口前，先在云厂商安全组 / 路由器上放行新端口（RDP 为 TCP+UDP）。
- 语言包和 OpenSSH Server 需要本机能访问 Windows Update。
- IP 封禁守护安装在 `C:\Program Files\ServerGuard`，由计划任务 `ServerGuard` 每分钟运行一次；
  阈值、窗口、封禁时长和白名单在同目录的 `config.json` 中。
- Windows 11 是客户端系统，同一时刻只允许一个交互式桌面会话。脚本不会修改 `termsrv.dll`
  绕过该限制；需要多人同时使用桌面请用 Windows Server + RDS。
- `Setup-RdpServer.ps1` 必须保持 UTF-8 with BOM 编码，否则 Windows PowerShell 5.1 会把中文读成乱码。
