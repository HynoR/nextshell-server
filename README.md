# NextShell Panel

自托管、开源的多人云 SSH 面板，NextShell 的服务端。NextShell 是直连主机的本地 SSH 工具；面板让一个团队共用一套服务器清单，两者之间通过 **Sync API v1** 同步（协议见 NextShell 仓库 `docs/v2/SYNC-PROTOCOL.md`）。

一个程序、一个端口：网页面板在 `/`，Sync API v1 在 `/api/sync/v1`。

## 网页面板

- **所有人**：左边是导航：切换空间，当前空间的主机、命令、密钥、凭据、代理，最下面是自己的账号。主机页左侧是目录树（数量含子目录），右侧是一张表，分页显示，可在选中的目录（含子目录）里搜索；每台主机可一键复制 `ssh` 命令，或在 NextShell 里直接打开。「我的账号」里能看到登录了 NextShell 的设备并让它们退出，也能改自己的密码。
- **员工**看共享空间是只读的：没有新建、编辑、删除的入口，服务端也会拒绝。自己的私人空间可以随意编辑。
- **管理员**还能在共享空间里新建、编辑、删除主机和目录；管理账号（角色、能看见的空间、设备数和最近同步，新建、重设密码、删除）；新建、改名、删除共享空间，勾选哪些员工能看见。
- **列表**：主机、命令、密钥、凭据、代理、账号、空间、记录都在服务端分页，每页 50、100 或 200 条。点一行在右侧打开详情和编辑；搜索、筛选、页码和打开的那一条都在网址里，可以收藏或发给同事。不开 JavaScript 也都能用（网页终端除外）。手机上导航和目录树收进菜单。
- **勾选主机后**可以设置登录、设置代理、移动到目录、删除。移动和删除先列出是哪几台，确认后才执行；逐台按版本检查，期间被别人改过的不动，并列出名字。全选只选当前这一页。
- **密钥和凭据**（各一页）：粘贴已有私钥，或在服务器上生成 Ed25519 / RSA 4096 新密钥。私钥存之前先解析：贴成公钥、文件不完整、私钥密码不对、PuTTY 格式都当场提示，不会等到连接时才失败。存进去之后只显示类型、指纹和公钥（可复制去 `authorized_keys`），私钥原文不回到任何浏览器。同一把密钥在一个空间里只存一份。凭据是多台主机共用的用户名加登录方式，改一次全部生效。还有主机或凭据在用的密钥、凭据不能删；页面显示有多少在用，「查看这些主机」列出是哪些。员工能看到这些页，不能改。
- **从 FinalShell 迁移**（主机页「更多 → 从 FinalShell 导入」）：上传 FinalShell 的 `conn` 文件夹（或整个配置目录、zip、单个连接文件），先预览再导入。目录结构照搬，保存的密码解出来后加密存放，FinalShell 自己的设置文件自动略过，空间里已有的主机（同用户、地址、端口）默认跳过，同名目录复用，重复导入不会多出一套。解析用的是 NextShell 同一份代码（`nextshell.dev/v2/finalshell`），延续 v1 的教训：只有指明了 `secret_key_id` 的主机才算密钥登录，不去猜 `authentication_type` 的数值。上传只在内存里处理，不写磁盘；预览只对上传者本人有效，30 分钟过期。
- **批量设置登录**（v1 的「批量绑定认证」）：直接勾选主机，或在主机页「更多 → 批量设置登录」里按目录（含子目录）、按「缺密钥或密码」或搜索筛出主机，默认全选，一次改成某个凭据、当场新建的凭据、某把密钥或密码，也可以同时改代理。每台主机按自己的版本保存，期间被别人改过的不会被覆盖。FinalShell 导入完成后直接带到这一页，选好要设置的就是刚导入、还不能登录的主机。
- **不能直接登录的主机会标出来**：「缺密钥」（密钥登录但没选密钥，FinalShell 导入的常见情况）和「未存密码」，主机页顶部提示有多少台，点「只看这些」筛出来，再一起设置。
- **代理**：在「代理」页管理 SOCKS5/SOCKS4 代理，主机设置和批量设置里可选；还有主机在用的代理不能删。
- **共享命令**（「命令」页）：团队常用命令，可按分组筛选、搜索、复制；管理员在网页上新建、编辑、删除。含 `[#名称]` 的自动标为模板，NextShell 发送前填写；可选「不自动回车」。编辑时保留 NextShell 写入而网页不显示的字段。成员只能查看和复制。
- **删除账号**：输入账号名确认。它的私人空间、NextShell 设备和网页登录一并清除，正在开的网页终端随之断开；它在共享空间里改过的东西保留，仍显示它的名字。不能删自己，也不能删最后一位管理员。
- **操作记录**（管理员，「记录」页）：谁在什么时候、从网页还是 NextShell 还是服务器命令行，新建、修改、删除了哪个空间的哪台主机、目录、密钥、凭据，以及账号和空间的变动；可按账号和时间筛选，能一直翻到最早的一条。网页终端的记录在同一页的另一个标签里。只记“改了什么东西”，不记改动内容，任何密码都不进记录。记录内容和记录本身一样加密落盘，保留一年。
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

还没做：跳板机（ProxyJump）。FinalShell 的私钥不在连接文件里，导入后需在面板上添加密钥或凭据（批量设置一步完成）。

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

## 安装

### Docker

支持 amd64 和 arm64。第一次启动时自动生成主密钥和自签名证书（在 `config` 卷里），之后沿用。

一行部署（`admin` 是管理员账号名，可以换）：

```bash
docker run -d --name nextshell-panel --restart unless-stopped -p 8443:8443 -v nextshell-panel-data:/data -v nextshell-panel-config:/config ghcr.io/hynor/nextshell-server:0.1.0-rc2 && sleep 3 && docker exec -it nextshell-panel nextshell-panel user add admin --role admin && docker logs nextshell-panel
```

它会让你输两次密码，最后打印证书指纹，填到 NextShell 里。密码输错中断了，单独再跑 `docker exec -it nextshell-panel nextshell-panel user add admin --role admin` 即可。

或者用 Compose（和上面二选一，两者的卷不是同一份）：

```bash
curl -LO https://raw.githubusercontent.com/HynoR/nextshell-server/main/deploy/compose.yaml
docker compose up -d --wait
docker compose exec panel nextshell-panel user add admin --role admin
docker compose logs panel      # 证书指纹，填到 NextShell 里
```

- `data` 卷是数据库，`config` 卷是主密钥和证书。**两个卷都要备份，并分开存放**；丢了 `config` 里的 `master.key`，数据就解不开。
- 用自己的证书：把 `cert.pem`、`key.pem` 放进 `config` 卷（uid 10001 可读）。
- 换成本机目录挂载时，目录要归 uid 10001 所有。
- 升级：先备份两个卷，再换成新的版本号。一行部署的，`docker rm -f nextshell-panel` 后用新版本号重跑那条命令里的 `docker run` 部分（数据在卷里，不会丢）；Compose 的，改 `compose.yaml` 里的版本号后 `docker compose up -d`。

### 二进制

[Releases](https://github.com/HynoR/nextshell-server/releases) 里有 Linux（amd64、arm64）和 macOS（arm64）的程序，静态编译，没有依赖。`SHA256SUMS` 用来校验。

```bash
curl -LO https://github.com/HynoR/nextshell-server/releases/download/v0.1.0-rc2/nextshell-panel-linux-amd64.tar.gz
tar xzf nextshell-panel-linux-amd64.tar.gz
sudo install -m 755 nextshell-panel-linux-amd64/nextshell-panel /usr/local/bin/
```

压缩包里的 `nextshell-panel.service` 是 systemd 单元，开头的注释写了怎么装。升级就是换掉程序再重启服务；升级前先备份数据目录。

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
- 没有公网证书：`nextshell-panel selfcert cert.pem key.pem panel.example.com` 生成一张自签名证书。
- 用自签名证书时，启动日志会打印证书指纹（SHA-256）：在 NextShell 里打开「使用自签名证书」，把它填进「证书指纹」。
- 面向公网时，扫描器的 TLS 握手失败不写日志，免得淹没真正的错误。
- 改密码会让该账号的所有设备退出登录。
- 删除记录的墓碑保留 90 天，操作记录和终端记录保留一年，每天清理一次。
- `user delete <账号> --yes` 删除账号；命令行的账号操作也进操作记录。设备登录同步、被注销也进操作记录。

浏览器打开 `https://<面板地址>/` 登录。在 NextShell 里：设置 → 云同步，填同一个地址。

## 开发

本仓库依赖 NextShell 仓库里的 `syncapi`（协议类型与客户端）和 `synctest`（一致性测试）。在 NextShell 发布这两个包之前，需要把 NextShell 检出在本仓库旁边（`../NextShell`）。CI 和发布用的是 `.nextshell-ref` 里写的那个 NextShell 提交：用到了 NextShell 的新改动，先推送 NextShell，再更新这个文件。

```bash
go test ./...
```

`internal/api` 的 `TestConformance` 跑的就是 NextShell 客户端所依赖的同一套一致性测试。

### 发布

推送 `v*` 标签即可，例如 `git tag v0.1.0 && git push origin v0.1.0`：GitHub Actions 跑完测试后创建 Release，并把镜像推到 `ghcr.io/hynor/nextshell-server`。带连字符的版本（`v0.2.0-rc1`）发布为预发布版，不动 `latest`。发布后把本文件和 `deploy/compose.yaml` 里的版本号一起改成新的。

本机构建同样的产物：`scripts/build.sh 0.1.0`，输出在 `dist/`。

## 许可

GPL-3.0，与 NextShell 相同。
