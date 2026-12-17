package turnstile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// However many ask at once, a token Cloudflare refuses never passes for "Cloudflare did not answer".
func TestCrowdDoesNotLookLikeAnOutage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond)
		w.Write([]byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
	}))
	defer srv.Close()
	v := New()
	v.URL, v.wait = srv.URL, 50*time.Millisecond
	var got [Busy + 1]atomic.Int32
	var wg sync.WaitGroup
	for range 400 {
		wg.Go(func() { got[v.Verify(context.Background(), "s", "garbage")].Add(1) })
	}
	wg.Wait()
	if got[Refused].Load() == 0 || got[Refused].Load()+got[Busy].Load() != 400 {
		t.Fatalf("refused %d, busy %d, unreachable %d", got[Refused].Load(), got[Busy].Load(), got[Unreachable].Load())
	}
}

func TestHangingUp(t *testing.T) {
	arrived, answer := make(chan struct{}, 100), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-answer
		w.Write([]byte(`{"success":false}`))
	}))
	defer srv.Close()
	v := New()
	v.URL, v.wait = srv.URL, time.Hour
	ctx, hangUp := context.WithCancel(context.Background())
	verdicts := make(chan Verdict, 100)
	for range cap(v.slots) {
		go func() { verdicts <- v.Verify(ctx, "s", "tok") }()
	}
	for range cap(v.slots) {
		<-arrived
	}
	hangUp() // with every slot taken: those under way go on, one that waits gives up
	if got := v.Verify(ctx, "s", "tok"); got != Busy {
		t.Error("hung up while waiting:", got)
	}
	v.wait = time.Millisecond
	if got := v.Verify(context.Background(), "s", "tok"); got != Busy {
		t.Error("no slot in time:", got)
	}
	close(answer)
	for range cap(v.slots) {
		if got := <-verdicts; got != Refused {
			t.Error("hung up while Cloudflare was asked:", got)
		}
	}
}

func TestVerify(t *testing.T) {
	var status int
	var body string
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.PostFormValue("secret") != "s" || r.PostFormValue("response") != "tok" {
			t.Error("sent", r.PostForm)
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	v := New()
	v.URL = srv.URL
	for _, c := range []struct {
		status int
		body   string
		want   Verdict
	}{
		{200, `{"success":true}`, Passed},
		{200, `{"success":false,"error-codes":["timeout-or-duplicate"]}`, Refused},
		{200, `{"success":false,"error-codes":["invalid-input-secret"]}`, BadSecret},
		{400, `{"success":false,"error-codes":["invalid-input-response"]}`, Refused},
		{200, `{"success":false,"error-codes":["internal-error"]}`, Unreachable},
		{503, `{"success":true}`, Unreachable},
		{429, `error code: 1015`, Busy},
		{302, ``, Unreachable},
		{200, `<html>`, Unreachable},
		{200, strings.Repeat(" ", 1<<20) + `{"success":true}`, Unreachable}, // more than is read
	} {
		status, body = c.status, c.body
		if got := v.Verify(context.Background(), "s", "tok"); got != c.want {
			t.Errorf("%d %.40s: %v, want %v", c.status, c.body, got, c.want)
		}
	}
	status, body = 200, `{"success":false}`
	n := calls
	if v.Verify(context.Background(), "s", "") != Refused || v.Verify(context.Background(), "s", strings.Repeat("x", 3000)) != Refused || calls != n {
		t.Error("a missing or oversized token was not refused here")
	}
	srv.Close()
	if got := v.Verify(context.Background(), "s", "tok"); got != Unreachable {
		t.Error("server down:", got)
	}
}
