# NextShell Panel

自托管、开源的多人云 SSH 面板，NextShell 的服务端。NextShell 是直连主机的本地 SSH 工具；面板让一个团队共用一套服务器清单，两者之间通过 **Sync API v1** 同步（协议见 NextShell 仓库 `docs/v2/SYNC-PROTOCOL.md`）。

现阶段只有同步服务和命令行账号管理，网页面板在后面。

## 权限

- 两种全局角色：**admin** 读写（看见、连接、新增、修改、删除），**member** 只读（看见、连接）。
- 每个账号有一个只属于自己的私人空间。
- 共享空间由 admin 建，由 admin 决定哪些 member 能看见。
- 机器不分所有权：同一空间里的主机大家共用。

## 数据怎么存

- 一个 SQLite 文件（`<数据目录>/panel.db`），文件权限 600。
- 每条记录的内容和密码都用**主密钥**（AES-256-GCM）加密后落盘。附加数据绑定了空间、类型和 ID，所以把密文挪到别的空间或记录下是解不开的。
- 账号名、角色、空间名、记录的类型/ID/版本号等索引信息不加密。
- 主密钥是单独的文件，必须放在数据目录**之外**，权限 600。只拷走或备份数据目录拿不到任何主机或密码。主密钥丢了，数据就解不开，请另行备份。
- 设备令牌只存 SHA-256；账号密码用 scrypt。
- 服务端能解开数据：它要校验引用、合并冲突、给网页面板用。这不是端到端加密，防的是数据文件或备份泄露。

## 用法

```bash
go build -o nextshell-panel ./cmd/nextshell-panel
./nextshell-panel keygen /etc/nextshell-panel/master.key
./nextshell-panel user add alice --role admin --data /var/lib/nextshell-panel --master-key /etc/nextshell-panel/master.key
./nextshell-panel serve --data /var/lib/nextshell-panel --master-key /etc/nextshell-panel/master.key \
    --listen :8443 --cert fullchain.pem --key privkey.pem
```

- 密码从终端或标准输入读，不出现在命令行参数里。
- 不给证书时只能监听回环地址，由前面的反向代理提供 HTTPS。
- 改密码会让该账号的所有设备退出登录。
- 删除记录的墓碑保留 90 天，每天清理一次。

在 NextShell 里：设置 → 云同步，填 `https://<面板地址>`。

## 开发

本仓库依赖 NextShell 仓库里的 `syncapi`（协议类型与客户端）和 `synctest`（一致性测试）。在 NextShell 发布这两个包之前，需要把 NextShell 检出在本仓库旁边（`../NextShell`）。

```bash
go test ./...
```

`internal/api` 的 `TestConformance` 跑的就是 NextShell 客户端所依赖的同一套一致性测试。

## 许可

GPL-3.0，与 NextShell 相同。
