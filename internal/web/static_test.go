package web

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// Every page names the static files by their content, so that no cache serves an old one to a new page.
func TestStaticFilesAreNamedByContent(t *testing.T) {
	names, e := files.ReadDir("templates")
	if e != nil {
		t.Fatal(e)
	}
	bare := regexp.MustCompile(`(?:href|src)="/static/`)
	used := regexp.MustCompile(`\{\{static "([^"]+)"\}\}`)
	found := 0
	for _, n := range names {
		b, _ := files.ReadFile("templates/" + n.Name())
		if bare.Match(b) {
			t.Errorf("%s names a static file without its version", n.Name())
		}
		for _, m := range used.FindAllStringSubmatch(string(b), -1) {
			found++
			if staticSums[m[1]] == "" {
				t.Errorf("%s: no file %s", n.Name(), m[1])
			}
		}
	}
	if found == 0 {
		t.Fatal("no static files found in the templates")
	}
	h := serveStatic()
	for url, keep := range map[string]bool{
		static("/static/panel.css"): true,
		"/static/panel.css":         false,
		"/static/panel.css?v=other": false,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		if got := w.Result().Header.Get("Cache-Control"); strings.Contains(got, "immutable") != keep || !keep && got != "no-store" {
			t.Errorf("%s: Cache-Control %q", url, got)
		}
	}
}
