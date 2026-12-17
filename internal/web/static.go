package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
)

// staticSums is a short hash of each embedded file, by its URL path.
var staticSums = func() map[string]string {
	sums := map[string]string{}
	e := fs.WalkDir(files, "static", func(path string, d fs.DirEntry, e error) error {
		if e != nil || d.IsDir() {
			return e
		}
		b, e := files.ReadFile(path)
		sum := sha256.Sum256(b)
		sums["/"+path] = hex.EncodeToString(sum[:6])
		return e
	})
	if e != nil {
		panic(e)
	}
	return sums
}()

// static is the address pages use for an embedded file. It changes with the content: a cache in front of the
// panel (Cloudflare keeps .css and .js unasked) would otherwise give the new pages the old files after an upgrade.
func static(path string) string { return path + "?v=" + staticSums[path] }

// serveStatic serves the embedded files. Only the address of this very content may be kept: while an upgrade
// runs, the old panel can be asked for the new one's.
func serveStatic() http.Handler {
	fs := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cache := "no-store"
		if sum := staticSums[r.URL.Path]; sum != "" && r.URL.Query().Get("v") == sum {
			cache = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cache)
		fs.ServeHTTP(w, r)
	})
}
