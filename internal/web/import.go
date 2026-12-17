package web

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/finalshell"
	"nextshell.dev/v2/syncapi"
)

// Importing FinalShell into a space, so a team moves over without each person going through NextShell:
// upload FinalShell's conn folder (or a zip of it), look at what will come in, then import. Parsing is
// NextShell's own (nextshell.dev/v2/finalshell). Uploads are read in memory, never written to disk:
// FinalShell's passwords are only obfuscated. What a preview holds stays in memory for half an hour,
// for the account that uploaded it.

const (
	importBodyLimit = 64 << 20 // what an upload may weigh
	importFiles     = 5000
	importLife      = 30 * time.Minute
)

type pendingImport struct {
	account, space string
	conns          []finalshell.Conn
	skipped        int
	warnings       []string
	at             time.Time
}

type imports struct {
	mu sync.Mutex
	m  map[string]*pendingImport
}

func (im *imports) put(p *pendingImport) string {
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.m == nil {
		im.m = map[string]*pendingImport{}
	}
	for k, v := range im.m {
		if time.Since(v.at) > importLife {
			delete(im.m, k)
		}
	}
	if len(im.m) >= 20 { // the oldest goes
		old := ""
		for k, v := range im.m {
			if old == "" || v.at.Before(im.m[old].at) {
				old = k
			}
		}
		delete(im.m, old)
	}
	b := make([]byte, 16)
	rand.Read(b)
	token := hex.EncodeToString(b)
	im.m[token] = p
	return token
}

func (im *imports) get(token, account, space string) *pendingImport {
	im.mu.Lock()
	defer im.mu.Unlock()
	p := im.m[token]
	if p == nil || p.account != account || p.space != space || time.Since(p.at) > importLife {
		return nil
	}
	return p
}

func (im *imports) drop(token string) {
	im.mu.Lock()
	delete(im.m, token)
	im.mu.Unlock()
}

// isImportUpload is the one request allowed a body past the usual limit.
func isImportUpload(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/s/") && strings.HasSuffix(r.URL.Path, "/import")
}

type importData struct {
	Space    navSpace
	Token    string
	Folders  []*folder
	Total    int
	Groups   int
	WithPass int
	NeedKey  int
	NoPass   int
	Dupes    int
	Skipped  int
	Warnings []string
	Rows     []importRow
	More     int
	Parent   string // as chosen, when the form failed
	Folder   string
	Dupe     string
}

type importRow struct {
	Folder, Name, Address, State string
	Dupe                         bool
}

func (s *Server) importPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "import", v, page{Title: "从 FinalShell 导入 · " + spaceName(sp), Section: "hosts", Data: importData{Space: navSpace{ID: sp.ID, Name: spaceName(sp)}}})
}

// uploaded reads the files of the upload: those of a folder (at their paths), loose JSON files and zips.
func uploaded(form *multipart.Form) ([]finalshell.File, error) {
	var out []finalshell.File
	total := 0
	add := func(p string, data []byte) error {
		if len(out) >= importFiles {
			return fmt.Errorf("文件超过 %d 个：只选 FinalShell 的 conn 文件夹", importFiles)
		}
		if total += len(data); total > importBodyLimit {
			return fmt.Errorf("内容超过 %d MB：只选 FinalShell 的 conn 文件夹", importBodyLimit>>20)
		}
		out = append(out, finalshell.File{Path: p, Data: data})
		return nil
	}
	read := func(fh *multipart.FileHeader) ([]byte, error) {
		f, e := fh.Open()
		if e != nil {
			return nil, e
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, importBodyLimit+1))
	}
	files := form.File["folder"]
	// One path a line; a browser submits a field's line breaks as CRLF.
	paths := strings.Split(strings.ReplaceAll(strings.Join(form.Value["paths"], ""), "\r\n", "\n"), "\n")
	for i, fh := range files {
		p := fh.Filename
		if _, params, e := mime.ParseMediaType(fh.Header.Get("Content-Disposition")); e == nil && strings.Contains(params["filename"], "/") {
			p = params["filename"] // a browser that sends the folder path
		} else if len(paths) == len(files) {
			p = paths[i] // panel.js sends them beside the files
		}
		if !strings.EqualFold(path.Ext(p), ".json") {
			continue // FinalShell keeps logs and the like beside its settings
		}
		data, e := read(fh)
		if e != nil {
			return nil, e
		}
		if e = add(p, data); e != nil {
			return nil, e
		}
	}
	for _, fh := range form.File["files"] {
		data, e := read(fh)
		if e != nil {
			return nil, e
		}
		if !strings.EqualFold(path.Ext(fh.Filename), ".zip") {
			if e = add(fh.Filename, data); e != nil {
				return nil, e
			}
			continue
		}
		z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if e != nil {
			return nil, fmt.Errorf("%s 不是有效的 zip", fh.Filename)
		}
		for _, zf := range z.File {
			if zf.FileInfo().IsDir() || !strings.EqualFold(path.Ext(zf.Name), ".json") {
				continue
			}
			rc, e := zf.Open()
			if e != nil {
				return nil, fmt.Errorf("%s：%v", zf.Name, e)
			}
			b, e := io.ReadAll(io.LimitReader(rc, importBodyLimit+1))
			rc.Close()
			if e != nil {
				return nil, fmt.Errorf("%s：%v", zf.Name, e)
			}
			if e = add(zf.Name, b); e != nil {
				return nil, e
			}
		}
	}
	return out, nil
}

func endpoint(user, host string, port int) string {
	return strings.ToLower(fmt.Sprintf("%s@%s:%d", user, host, port))
}

func (s *Server) previewImport(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	d := importData{Space: navSpace{ID: sp.ID, Name: spaceName(sp)}}
	fail := func(msg string) {
		s.render(w, r, http.StatusBadRequest, "import", v, page{Title: "从 FinalShell 导入 · " + d.Space.Name, Section: "hosts", Error: msg, Data: d})
	}
	if r.MultipartForm == nil {
		fail("请选择 FinalShell 的 conn 文件夹，或它的 zip")
		return
	}
	files, e := uploaded(r.MultipartForm)
	if e != nil {
		fail(e.Error())
		return
	}
	res := finalshell.Collect(files)
	if len(res.Conns) == 0 {
		msg := "没有找到 FinalShell 的连接。请选择 FinalShell 配置目录下的 conn 文件夹（里面是 *_connect_config.json）"
		if len(res.Warnings) > 0 {
			msg += "；读不了的文件：" + strings.Join(res.Warnings[:min(3, len(res.Warnings))], "；")
		}
		fail(msg)
		return
	}
	token := s.imports.put(&pendingImport{account: v.Account.ID, space: sp.ID, conns: res.Conns, skipped: res.Skipped, warnings: res.Warnings, at: time.Now()})
	http.Redirect(w, r, "/s/"+sp.ID+"/import/"+token, http.StatusSeeOther)
}

func (s *Server) importPreviewPage(w http.ResponseWriter, r *http.Request, v session) {
	if sp, ok := s.writableSpace(w, r, v); ok {
		s.showPreview(w, r, v, sp, http.StatusOK, "")
	}
}

// showPreview renders what an upload would bring in; after a refused form, with what was chosen.
func (s *Server) showPreview(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string) {
	p := s.imports.get(r.PathValue("token"), v.Account.ID, sp.ID)
	if p == nil {
		s.refuse(w, r, "/s/"+sp.ID+"/import", "这次上传已过期，请重新选择文件")
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	have := map[string]bool{}
	for _, h := range c.hosts {
		have[endpoint(h.User, h.Host, h.Port)] = true
	}
	d := importData{Space: navSpace{ID: sp.ID, Name: spaceName(sp)}, Token: r.PathValue("token"), Folders: c.sortedFolders(), Total: len(p.conns),
		Skipped: p.skipped, Warnings: p.warnings, Folder: "FinalShell 导入"}
	if r.Method == http.MethodPost {
		d.Parent, d.Folder, d.Dupe = r.PostFormValue("parent"), r.PostFormValue("new_folder"), r.PostFormValue("dupes")
	}
	groups := map[string]bool{}
	for _, cn := range p.conns {
		row := importRow{Folder: strings.Join(cn.Group, " / "), Name: cn.Name, Address: fmt.Sprintf("%s@%s:%d", cn.User, cn.Host, cn.Port), Dupe: have[endpoint(cn.User, cn.Host, cn.Port)]}
		for i := range cn.Group {
			groups[strings.Join(cn.Group[:i+1], "/")] = true
		}
		switch {
		case cn.KeyID != "":
			d.NeedKey++
			row.State = "缺密钥"
		case cn.HasPassword():
			d.WithPass++
			row.State = "带密码"
		default:
			d.NoPass++
			row.State = "未存密码"
		}
		if row.Dupe {
			d.Dupes++
		}
		if len(d.Rows) < 300 {
			d.Rows = append(d.Rows, row)
		}
	}
	d.Groups, d.More = len(groups), len(p.conns)-len(d.Rows)
	sort.SliceStable(d.Rows, func(i, j int) bool { return d.Rows[i].Folder < d.Rows[j].Folder })
	s.render(w, r, status, "import_preview", v, page{Title: "从 FinalShell 导入 · " + d.Space.Name, Section: "hosts", Error: msg, Data: d})
}

func (s *Server) commitImport(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	token := r.PathValue("token")
	p := s.imports.get(token, v.Account.ID, sp.ID)
	if p == nil {
		s.refuse(w, r, "/s/"+sp.ID+"/import", "这次上传已过期，请重新选择文件")
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	var changes []syncapi.Change
	// Folders: below the one chosen, or a new one; one already there with the same name is reused, so
	// importing again fills the same tree.
	byName := map[string]string{}
	for _, f := range c.folders {
		byName[f.ParentID+"\x00"+f.Name] = f.ID
	}
	folder := func(parent, name string) string {
		if id := byName[parent+"\x00"+name]; id != "" {
			return id
		}
		id := uuid.NewString()
		byName[parent+"\x00"+name] = id
		data := map[string]any{"id": id, "name": name, "sortIndex": 0, "createdAt": now}
		if parent != "" {
			data["parentId"] = parent
		}
		raw, _ := json.Marshal(data)
		changes = append(changes, syncapi.Change{Kind: "folder", ID: id, Data: raw})
		return id
	}
	root := r.PostFormValue("parent")
	if root != "" && c.folders[root] == nil {
		s.showPreview(w, r, v, sp, http.StatusBadRequest, "选的目录已经不在了，请重新选择")
		return
	}
	if name := strings.TrimSpace(r.PostFormValue("new_folder")); name != "" {
		if len(name) > 200 || strings.ContainsAny(name, "/\\") {
			s.showPreview(w, r, v, sp, http.StatusBadRequest, "目录名不能含 / 或 \\")
			return
		}
		root = folder(root, name)
	}
	skipDupes := r.PostFormValue("dupes") != "import"
	have := map[string]bool{}
	for _, h := range c.hosts {
		have[endpoint(h.User, h.Host, h.Port)] = true
	}
	imported, skipped, lacking := 0, 0, 0
	for _, cn := range p.conns {
		ep := endpoint(cn.User, cn.Host, cn.Port)
		if skipDupes && have[ep] {
			skipped++
			continue
		}
		have[ep] = true
		parent := root
		for _, g := range cn.Group {
			parent = folder(parent, g)
		}
		id := uuid.NewString()
		data := map[string]any{"id": id, "name": cn.Name, "host": cn.Host, "port": cn.Port, "user": cn.User, "auth": "password",
			"encoding": cn.Encoding, "keepalive": 30, "monitorSession": true, "strictHostKeyChecking": false, "createdAt": now,
			"backspaceMode": "ascii-backspace", "deleteMode": "vt220-delete", "notes": "从 FinalShell 导入"}
		if cn.DeleteKey {
			data["backspaceMode"] = "ascii-delete"
		}
		if parent != "" {
			data["folderId"] = parent
		}
		if cn.KeyID != "" { // FinalShell's key is not in its connection files: the host waits for one
			data["auth"], data["needsKeyRebind"], data["originalAuth"] = "key", true, "key"
		}
		var secret *string
		if cn.HasPassword() {
			pw := cn.Password
			secret = &pw
		}
		if cn.KeyID != "" || secret == nil {
			lacking++
		}
		raw, _ := json.Marshal(data)
		changes = append(changes, syncapi.Change{Kind: "connection", ID: id, Data: raw, Secret: secret})
		imported++
	}
	if imported == 0 {
		s.imports.drop(token)
		s.done(w, r, "/s/"+sp.ID, fmt.Sprintf("没有导入：%d 台主机这个空间里都已经有了", skipped))
		return
	}
	res, _, e := s.Store.PushVia(sp.ID, v.Account, store.ViaWeb, changes)
	if e != nil {
		s.internal(w, e)
		return
	}
	failed := 0
	for _, x := range res {
		if x.Status != syncapi.StatusOK {
			failed++
		}
	}
	s.imports.drop(token)
	s.Store.Audit(v.Account, store.AuditEntry{Via: store.ViaWeb, Action: "import.finalshell", Space: spaceName(sp), Detail: fmt.Sprintf("%d 台主机，跳过 %d 台已有的", imported-failed, skipped)})
	msg := fmt.Sprintf("已从 FinalShell 导入 %d 台主机", imported-failed)
	if skipped > 0 {
		msg += fmt.Sprintf("，跳过 %d 台已有的", skipped)
	}
	if failed > 0 {
		msg += fmt.Sprintf("，%d 条没能保存", failed)
	}
	if lacking > 0 {
		// The next step is the one that makes them usable.
		to := "/s/" + sp.ID + "/batch?need=1"
		if root != "" {
			to += "&folder=" + root
		}
		s.done(w, r, to, msg+fmt.Sprintf("。其中 %d 台还缺密钥或密码：在这里一次设好", lacking))
		return
	}
	s.done(w, r, "/s/"+sp.ID, msg)
}
