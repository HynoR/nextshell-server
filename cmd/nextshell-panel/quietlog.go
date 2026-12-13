package main

import (
	"bytes"
	"io"
	"log"
)

// strangerNoise is what net/http logs when a client fails before sending a request: a panel facing
// the internet hears scanners do that hundreds of times an hour, and those lines bury the ones that
// matter. Nothing in them needs the operator: the connection is simply dropped.
var strangerNoise = [][]byte{
	[]byte("http: TLS handshake error from "),
	[]byte("error reading preface from client "),
}

// quietWriter drops strangerNoise and passes every other server error line on.
type quietWriter struct{ w io.Writer }

func (q quietWriter) Write(p []byte) (int, error) {
	for _, n := range strangerNoise {
		if bytes.Contains(p, n) {
			return len(p), nil
		}
	}
	return q.w.Write(p)
}

// serverLog is the http.Server's error log: the standard log's output and format, less strangerNoise.
func serverLog() *log.Logger {
	return log.New(quietWriter{log.Writer()}, log.Prefix(), log.Flags())
}
