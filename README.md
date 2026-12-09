# NextShell Panel

自托管、开源的多人云 SSH 面板，NextShell 的服务端。NextShell 是直连主机的本地 SSH 工具；面板让一个团队共用一套服务器清单，两者之间通过 **Sync API v1** 同步（协议见 NextShell 仓库 `docs/v2/SYNC-PROTOCOL.md`）。

一个程序、一个端口：网页面板在 `/`，Sync API v1 在 `/api/sync/v1`。

## 网页面板

- **所有人**：登录后看到自己能看见的空间，按目录分组的主机清单，可搜索；每台主机可一键复制 `ssh` 命令，或在 NextShell 里直接打开。「我的账号」里能看到登录了 NextShell 的设备并让它们退出，也能改自己的密码。
- **员工**看共享空间是只读的：没有新建、编辑、删除的入口，服务端也会拒绝。自己的私人空间可以随意编辑。
- **管理员**还能在共享空间里新建、编辑、删除主机和目录；管理账号（新建、改角色、重设密码）；新建、改名、删除共享空间，勾选哪些员工能看见。
- 网页上的修改和 NextShell 推送走同一套版本检查：别人刚改过的主机，旧表单保存时会提示重新打开，不会悄悄覆盖。NextShell 在下次同步时拿到网页上的修改。网页只改它认识的字段，NextShell 加的其他字段（标签、颜色等）原样保留。
- 已存的密码在网页上永远不显示，管理员也看不到；留空表示不变。
- 安全：会话 Cookie 是 HttpOnly + SameSite=Strict（HTTPS 下加 Secure），服务端只存它的 SHA-256，7 天过期，改密码即全部失效；每个表单带会话令牌并校验来源；严格的 CSP，页面不依赖任何外部资源；登录有频率限制；不能改自己的角色，防止把最后一位管理员降掉。

## 网页终端

主机列表和主机页上的「终端」在新标签页里打开一个 SSH 会话：面板服务器用空间里存的密码、密钥或凭据（支持 SOCKS4/5 代理）去连主机，浏览器只收发终端字节，任何密码和私钥都不会发到浏览器。

- **谁能用**：共享空间里的主机，所有看得见它的人都能连（员工也能，这是「看见并连接」）。私人空间里的主机只有管理员能从网页连：私人空间的内容由各人自己填，若放开，员工就能借面板服务器去连它所在内网的任意地址。
- **主机指纹**：第一次连接时显示服务器出示的指纹，由能修改这个空间的人核对后记录。指纹写进主机记录，NextShell 同步后也按它校验。指纹对不上一律拒绝，只能在主机设置里清除旧指纹后重新确认。
- **会话随权限结束**：退出登录、改密码、被移出空间或面板关闭终端，正在进行的会话会在 20 秒内断开。30 分钟没有输入自动断开（`--terminal-idle`）。每个账号最多同时 8 个会话。
- **终端记录**（管理员）：谁、何时、从哪个 IP、连了哪台主机、怎么结束的。不记录会话内容。主机名和地址在库里同样加密。
- 不支持：SSH Agent 认证（面板上没有你的 Agent）、需要回答多个问题的交互式验证、跳板机。这些请用 NextShell。
- 关闭：`serve --terminal=false`。放在反向代理后面时，代理要转发 WebSocket。
- 前端用 [xterm.js](https://xtermjs.org/)（MIT），随程序打包在 `internal/web/static/vendor`，不从外部加载。终端页因 xterm.js 需要，允许内联样式；脚本仍只允许本站。

还没做：网页上管理密钥和凭据（目前在 NextShell 里把它们连同主机复制进空间）、删除账号、网页操作日志。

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

浏览器打开 `https://<面板地址>/` 登录。在 NextShell 里：设置 → 云同步，填同一个地址。

## 开发

本仓库依赖 NextShell 仓库里的 `syncapi`（协议类型与客户端）和 `synctest`（一致性测试）。在 NextShell 发布这两个包之前，需要把 NextShell 检出在本仓库旁边（`../NextShell`）。

```bash
go test ./...
```

`internal/api` 的 `TestConformance` 跑的就是 NextShell 客户端所依赖的同一套一致性测试。

## 许可

GPL-3.0，与 NextShell 相同。
