package web

import (
	"bufio"
	"bytes"
	"log"
	"net"
	"os"
	"strings"
	"testing"
)

// A request path is decoded (%0A is a newline) and anyone can send one: it must not start a log line
// of its own, and a POST to a path the panel does not have is not logged at all.
func TestRequestPathsCannotForgeLogLines(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	_, base := fixture(t)
	host := strings.TrimPrefix(base, "http://")
	for _, h := range []string{"Sec-Fetch-Site: same-origin\r\n", "Origin: https://evil.example\r\n"} {
		c, e := net.Dial("tcp", host)
		if e != nil {
			t.Fatal(e)
		}
		c.Write([]byte("POST /nope%0AFORGED%20line HTTP/1.1\r\nHost: " + host + "\r\n" + h + "Content-Length: 0\r\nConnection: close\r\n\r\n"))
		bufio.NewReader(c).ReadString('\n')
		c.Close()
	}
	got := buf.String()
	for _, l := range strings.Split(got, "\n") {
		if strings.HasPrefix(l, "FORGED") {
			t.Fatalf("request path started its own log line %q; log:\n%s", l, got)
		}
	}
	if !strings.Contains(got, `refused POST "/nope\nFORGED line"`) {
		t.Errorf("the refused cross-origin POST is not logged, quoted:\n%s", got)
	}
	if strings.Contains(got, "→ 404") {
		t.Errorf("a POST to an unknown path was logged:\n%s", got)
	}
}
