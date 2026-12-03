package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func voucher(key []byte, now time.Time) string {
	b := make([]byte, 16)
	rand.Read(b)
	body := fmt.Sprintf("%d.%x", now.Unix()+240, b)
	return body + "." + mac(key, network+"/spend", body)
}
func TestBudgetAndRetry(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	now := time.Now()
	req := request{Network: network, Op: "write", Ticket: voucher(key, now), Ciphertext: make([]byte, blobSize)}
	rand.Read(req.Ciphertext)
	var wg sync.WaitGroup
	var out [2]result
	var errs [2]error
	for i := range out {
		wg.Add(1)
		go func() { defer wg.Done(); out[i], errs[i] = update(dir, key, req, now) }()
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || out[0].Maintenance == "" || out[0].Maintenance != out[1].Maintenance {
		t.Fatalf("retry failed: %v", errs)
	}
	state := func() ledger {
		b, err := os.ReadFile(filepath.Join(dir, "model.json"))
		if err != nil {
			t.Fatal(err)
		}
		var l ledger
		if err = json.Unmarshal(b, &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	if state().Spent != (cost{30_000_000, 10_000_000}) {
		t.Fatal("retried write was not charged once")
	}
	id := out[0].BlobID
	reused := request{Network: network, Op: "delete", Ticket: req.Ticket, BlobID: id, Maintenance: out[0].Maintenance}
	if _, err := update(dir, key, reused, now); err == nil {
		t.Fatal("accepted an already spent authorization for a different operation")
	}
	call := func(op, cap string, moment time.Time) (result, error) {
		return update(dir, key, request{Network: network, Op: op, Ticket: voucher(key, moment), BlobID: id, Maintenance: cap}, moment)
	}
	if _, err := call("delete", "wrong", now); err == nil {
		t.Fatal("maintenance required")
	}
	if _, err := call("renew", out[0].Maintenance, now); err != nil {
		t.Fatal(err)
	}
	if _, err := call("renew", out[0].Maintenance, now); err == nil {
		t.Fatal("accepted excessive horizon")
	}
	if _, err := call("read", "", now.AddDate(0, 0, 4)); err == nil {
		t.Fatal("read expired storage")
	}
	before := state().Spent
	for _, limit := range []cost{{maxFrost, before.Mist}, {before.Frost, maxMist}} {
		l := state()
		l.Spent = limit
		b, _ := json.Marshal(l)
		if err := os.WriteFile(filepath.Join(dir, "model.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := call("renew", out[0].Maintenance, now.AddDate(0, 0, 2)); err == nil {
			t.Fatal("budget limit ignored")
		}
		unchanged := state()
		if unchanged.Spent != limit || unchanged.Blobs[id].EndEpoch != out[0].EndEpoch+2 {
			t.Fatal("rejected operation changed durable state")
		}
	}
}
func TestGlobalCapacityAndAdmission(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	now := time.Now()
	req := request{Network: network, Op: "write", Ciphertext: make([]byte, blobSize)}
	deny := func(r request) {
		t.Helper()
		if _, err := update(dir, key, r, now); err == nil {
			t.Fatal("expected refusal")
		}
	}
	deny(req)
	req.Ticket = voucher(key, now.Add(-time.Hour))
	deny(req)
	req.Ticket = voucher(key, now)
	req.Network = "testnet"
	deny(req)
	req.Network = "mainnet"
	deny(req)
	req.Network = network
	req.Ciphertext = make([]byte, blobSize+1)
	deny(req)
	req.Ciphertext = make([]byte, blobSize)
	for i := 0; i < maxLive; i++ {
		req.Ticket = voucher(key, now)
		rand.Read(req.Ciphertext)
		if _, err := update(dir, key, req, now); err != nil {
			t.Fatal(err)
		}
	}
	req.Ticket = voucher(key, now)
	rand.Read(req.Ciphertext)
	deny(req)
}
