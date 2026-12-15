// Command nextshell-panel is the self-hosted NextShell cloud SSH panel: the web panel and Sync API v1
// on one port, and account management from the command line.
//
//go:debug multipartmaxparts=6000
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"nextshell.dev/panel/internal/api"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/web"
	"nextshell.dev/v2/syncapi"
)

// version is set by scripts/build.sh.
var version = "dev"

const usage = `nextshell-panel — NextShell 云 SSH 面板

  nextshell-panel keygen <主密钥文件>              生成主密钥（放在数据目录之外，丢了数据就打不开）
  nextshell-panel selfcert <证书文件> <私钥文件> [域名或 IP …]   生成自签名证书
  nextshell-panel serve  [选项]                     启动服务
  nextshell-panel user add <账号> [--role member]   新建账号，密码从标准输入读
  nextshell-panel user passwd <账号>                改密码（该账号所有设备随之退出）
  nextshell-panel user role <账号> <admin|member>   改角色
  nextshell-panel user delete <账号> --yes          删除账号和它的私人空间
  nextshell-panel user list
  nextshell-panel version

公共选项：--data <目录>（默认 ./data）  --master-key <文件>（或环境变量 NEXTSHELL_PANEL_MASTER_KEY）
serve 选项：--listen <地址>（默认 127.0.0.1:8443）  --cert <文件> --key <文件>
  不给证书时只能监听本机回环地址，由前面的反向代理负责 HTTPS（需转发 WebSocket）。
  --terminal=false 关闭网页终端；--terminal-idle 30m 无输入多久后关闭会话。
`

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("nextshell-panel: ")
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "错误：", e)
		os.Exit(1)
	}
}

type common struct{ data, key *string }

func flags(name string) (*flag.FlagSet, common) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	return fs, common{
		data: fs.String("data", "data", ""),
		key:  fs.String("master-key", os.Getenv("NEXTSHELL_PANEL_MASTER_KEY"), ""),
	}
}

func (c common) open() (*store.Store, error) {
	k, e := store.LoadKey(*c.key, *c.data)
	if e != nil {
		return nil, e
	}
	return store.Open(filepath.Join(*c.data, "panel.db"), k)
}

// parse lets flags follow positional arguments, as in `user add alice --role admin`.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if e := fs.Parse(args); e != nil {
			return nil, e
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("缺少子命令")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:])
	case "selfcert":
		return selfcert(args[1:])
	case "version", "--version":
		fmt.Println("nextshell-panel", version)
		return nil
	case "serve":
		return serve(args[1:])
	case "user":
		return user(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("未知子命令 %q", args[0])
}

func keygen(args []string) error {
	if len(args) != 1 {
		return errors.New("用法：nextshell-panel keygen <主密钥文件>")
	}
	f, e := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if e != nil {
		return fmt.Errorf("%w（不会覆盖已有的主密钥）", e)
	}
	if _, e = f.WriteString(store.NewKey() + "\n"); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	fmt.Fprintf(os.Stderr, "已生成 %s。请另行备份：丢了它，数据目录里的记录就无法解开。\n", args[0])
	return nil
}

func loopback(addr string) bool {
	host, _, e := net.SplitHostPort(addr)
	if e != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func serve(args []string) error {
	fs, c := flags("serve")
	listen := fs.String("listen", "127.0.0.1:8443", "")
	cert := fs.String("cert", "", "")
	key := fs.String("key", "", "")
	term := fs.Bool("terminal", true, "")
	idle := fs.Duration("terminal-idle", 30*time.Minute, "")
	if _, e := parse(fs, args); e != nil {
		return e
	}
	if (*cert == "") != (*key == "") {
		return errors.New("--cert 和 --key 要一起给")
	}
	if *cert == "" && !loopback(*listen) {
		return errors.New("没有证书时只能监听回环地址（如 127.0.0.1:8443），由反向代理提供 HTTPS；否则请给 --cert/--key")
	}
	st, e := c.open()
	if e != nil {
		return e
	}
	defer st.Close()
	if list, _ := st.Accounts(); len(list) == 0 {
		log.Print("还没有账号：先用 `nextshell-panel user add <账号> --role admin` 建一个管理员")
	}
	mux := http.NewServeMux()
	syncAPI := api.New(st, "nextshell-panel")
	ui := web.New(st)
	// One budget per account name, whichever door the guesses come through.
	ui.Logins = syncAPI.Logins
	mux.Handle(syncapi.Prefix+"/", syncAPI)
	ui.Terminal.Enabled, ui.Terminal.Idle = *term, *idle
	mux.Handle("/", ui)
	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute, // a WebSocket connection is hijacked, which clears both
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          serverLog(),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go collect(ctx, st)
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	log.Printf("版本 %s，面板在 %s://%s/ ，Sync API v1 在 %s", version, scheme, *listen, syncapi.Prefix)
	if *cert != "" {
		if fp, e := certFingerprint(*cert, *key); e == nil {
			log.Printf("证书指纹（SHA-256，自签名证书时填到 NextShell 的「证书指纹」）：%s", fp)
		}
		e = srv.ListenAndServeTLS(*cert, *key)
	} else {
		e = srv.ListenAndServe()
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

// collect drops tombstones past the protocol's retention, once at start and then daily.
func collect(ctx context.Context, st *store.Store) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		if e := st.Collect(st.Now().AddDate(0, 0, -syncapi.TombstoneDays)); e != nil {
			log.Printf("清理删除记录：%v", e)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func readPassword(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		a, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if e != nil {
			return "", e
		}
		fmt.Fprint(os.Stderr, "再输一次：")
		b, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if e != nil {
			return "", e
		}
		if string(a) != string(b) {
			return "", errors.New("两次输入不一致")
		}
		return string(a), nil
	}
	line, e := bufio.NewReader(os.Stdin).ReadString('\n')
	if e != nil && line == "" {
		return "", errors.New("从标准输入读不到密码")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func user(args []string) error {
	if len(args) == 0 {
		return errors.New("用法：nextshell-panel user <add|passwd|role|delete|list> …")
	}
	fs, c := flags("user " + args[0])
	role := fs.String("role", syncapi.RoleMember, "")
	yes := fs.Bool("yes", false, "")
	pos, e := parse(fs, args[1:])
	if e != nil {
		return e
	}
	need := map[string]int{"add": 1, "passwd": 1, "role": 2, "delete": 1, "list": 0}
	n, ok := need[args[0]]
	if !ok {
		return fmt.Errorf("未知命令 user %s", args[0])
	}
	if len(pos) != n {
		return fmt.Errorf("user %s 需要 %d 个参数", args[0], n)
	}
	st, e := c.open()
	if e != nil {
		return e
	}
	defer st.Close()
	switch args[0] {
	case "add":
		pw, e := readPassword("密码：")
		if e != nil {
			return e
		}
		a, e := st.AddAccount(pos[0], pw, *role)
		if e != nil {
			return e
		}
		cliAudit(st, "account.add", a.Name, roleName[a.Role])
		fmt.Printf("已新建 %s（%s）\n", a.Name, a.Role)
	case "passwd":
		pw, e := readPassword("新密码：")
		if e != nil {
			return e
		}
		if e = st.SetPassword(pos[0], pw); e != nil {
			return e
		}
		cliAudit(st, "account.password", pos[0], "")
		fmt.Printf("已修改 %s 的密码，它的设备都已退出登录\n", pos[0])
	case "role":
		if e = st.SetRole(pos[0], pos[1]); e != nil {
			return e
		}
		cliAudit(st, "account.role", pos[0], roleName[pos[1]])
		fmt.Printf("%s 现在是 %s\n", pos[0], pos[1])
	case "delete":
		if !*yes {
			return fmt.Errorf("删除 %s 会一并删除它的私人空间；确认请加 --yes", pos[0])
		}
		a, e := st.DeleteAccount(pos[0])
		if e != nil {
			return e
		}
		cliAudit(st, "account.delete", a.Name, roleName[a.Role])
		fmt.Printf("已删除 %s，以及它的私人空间和设备\n", a.Name)
	case "list":
		list, e := st.Accounts()
		if e != nil {
			return e
		}
		for _, a := range list {
			fmt.Printf("%-24s %s\n", a.Name, a.Role)
		}
	}
	return nil
}

func cliAudit(st *store.Store, action, target, detail string) {
	if e := st.Audit(store.Account{}, store.AuditEntry{Via: store.ViaCLI, Action: action, Target: target, Detail: detail}); e != nil {
		log.Printf("记录操作失败：%v", e)
	}
}

var roleName = map[string]string{syncapi.RoleAdmin: "管理员", syncapi.RoleMember: "员工"}
