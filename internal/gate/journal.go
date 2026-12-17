package gate

import (
	"context"
	"log"
	"sort"
	"sync"
	"time"

	"nextshell.dev/panel/internal/store"
)

// Journal writes the sign-in log. What works is written at once; failures, which anyone can cause, and
// syncs, which happen all the time, are added up in memory and written about once a minute.
type Journal struct {
	st *store.Store

	mu    sync.Mutex
	fails map[store.LoginEntry]*store.LoginEntry // by what makes two failures equal
	named map[string]int                         // of those, how many are each account's
	syncs map[string]*store.LoginEntry           // by device and day

	flush sync.Mutex // one flush at a time, so that a reader sees everything from before it asked
}

const (
	flushEvery = time.Minute
	// Different failures kept between two flushes, so that an attacker's addresses and device names fill
	// neither the memory nor, a minute at a time, the disk. The rest go into one entry per account and
	// kind. Each account has its own share, so that failures as one do not blur those of the others;
	// beyond maxFails there is no telling accounts apart either.
	maxPerAccount, maxNobodys, maxFails = 20, 100, 2000
	manyPlaces                          = "多个地址"
)

// OK logs something that worked.
func (j *Journal) OK(e store.LoginEntry) {
	e.OK = true
	if err := j.st.AddLogins(e); err != nil {
		log.Printf("登录记录：%v", err)
	}
}

// Fail logs a failure.
func (j *Journal) Fail(e store.LoginEntry) {
	e.OK, e.At, e.First, e.Count = false, "", "", 0
	now := j.st.Stamp()
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.fails == nil {
		j.fails, j.named = map[store.LoginEntry]*store.LoginEntry{}, map[string]int{}
	}
	most := maxPerAccount
	if e.Account == "" {
		most = maxNobodys
	}
	if j.fails[e] == nil && (j.named[e.Account] >= most || len(j.fails) >= maxFails) {
		e = store.LoginEntry{Kind: e.Kind, Account: e.Account, AccountName: e.AccountName, Unknown: e.Unknown, Reason: e.Reason, IP: manyPlaces}
		if j.fails[e] == nil && len(j.fails) >= maxFails {
			e.Account, e.AccountName = "", ""
		}
	}
	f := j.fails[e]
	if f == nil {
		c := e
		f = &c
		f.First = now
		j.fails[e] = f
		j.named[e.Account]++
	}
	f.At = now
	f.Count++
}

// Sync counts one round of a device's syncing, or (rounds 0) changes it pushed.
func (j *Journal) Sync(a store.Account, d store.Device, ip string, rounds, changes int) {
	now := j.st.Stamp()
	key := d.ID + "|" + j.st.Now().Local().Format("2006-01-02")
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.syncs == nil {
		j.syncs = map[string]*store.LoginEntry{}
	}
	e := j.syncs[key]
	if e == nil {
		e = &store.LoginEntry{OK: true, Kind: store.LoginSync, Account: a.ID, DeviceID: d.ID, First: now}
		j.syncs[key] = e
	}
	e.AccountName, e.Device, e.IP, e.At = a.Name, d.Name, ip, now
	e.Count += rounds
	e.Changes += changes
}

// Flush writes what has been added up.
func (j *Journal) Flush() {
	j.flush.Lock()
	defer j.flush.Unlock()
	j.mu.Lock()
	var list []store.LoginEntry
	for _, e := range j.fails {
		list = append(list, *e)
	}
	for _, e := range j.syncs {
		list = append(list, *e)
	}
	j.fails, j.syncs, j.named = nil, nil, nil
	j.mu.Unlock()
	if len(list) == 0 {
		return
	}
	sort.Slice(list, func(a, b int) bool { return list[a].At < list[b].At })
	if e := j.st.AddLogins(list...); e != nil {
		log.Printf("登录记录：%v", e)
	}
}

// Run flushes until ctx ends; the caller flushes once more when the last request is done.
func (j *Journal) Run(ctx context.Context) {
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			j.Flush()
		}
	}
}
