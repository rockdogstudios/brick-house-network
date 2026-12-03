// Local reference sponsor and transactional Walrus ledger double. Accepts only
// a fixed operation vocabulary on stdin; has no wallet, RPC, or broadcast path.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const network = "local-testnet-model"
const blobSize = 4096
const maxLive = 4
const maxFrost = 250_000_000
const maxMist = 100_000_000

type cost struct{ Frost, Mist int64 }
type request struct {
	Network, Op, Ticket, BlobID, Maintenance string
	Ciphertext                               []byte
}
type result struct {
	BlobID, Maintenance string
	EndEpoch            int64
	Ciphertext          []byte `json:",omitempty"`
}
type lease struct {
	Ciphertext []byte
	EndEpoch   int64
	Serial     string
}
type receipt struct {
	Fingerprint string
	Until       int64
	Result      result
}
type ledger struct {
	Spent  cost
	Recent map[string]receipt
	Blobs  map[string]lease
}

func mac(key []byte, domain, value string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(domain + "|" + value))
	return hex.EncodeToString(h.Sum(nil))
}
func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func ticketExpiry(key []byte, ticket string, now int64) (int64, error) {
	parts := strings.Split(ticket, ".")
	if len(parts) != 3 || len(parts[1]) != 32 {
		return 0, errors.New("invalid storage authorization")
	}
	until, err := strconv.ParseInt(parts[0], 10, 64)
	expected := mac(key, network+"/spend", parts[0]+"."+parts[1])
	if err != nil || until <= now || until > now+300 || !hmac.Equal([]byte(parts[2]), []byte(expected)) {
		return 0, errors.New("expired or invalid storage authorization")
	}
	return until, nil
}

// The actual Walrus RS2 encoder computes a blob ID with the local fixture's fixed ten shards.
func walrusID(dir string, blob []byte) (string, error) {
	f, err := os.CreateTemp(dir, "ciphertext-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(blob)
	closeErr := f.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "walrus", "blob-id", "--n-shards", "10", "--json", f.Name())
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "XDG_CONFIG_HOME=" + dir, "HOME=" + dir, "RUST_LOG=error"}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("offline Walrus encoding: %w", err)
	}
	var v struct {
		BlobID          string
		UnencodedLength int
		EncodingType    string
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return "", err
	}
	id, err := base64.RawURLEncoding.DecodeString(v.BlobID)
	if err != nil || len(id) != 32 || v.EncodingType != "RS2" || v.UnencodedLength != len(blob) {
		return "", errors.New("invalid encoder result")
	}
	return v.BlobID, nil
}
func update(dir string, key []byte, req request, now time.Time) (result, error) {
	if len(key) != 32 || req.Network != network {
		return result{}, errors.New("local storage model only")
	}
	if req.Op != "read" && req.Op != "write" && req.Op != "renew" && req.Op != "delete" {
		return result{}, errors.New("unsupported storage operation")
	}
	// The private directory is provisioned by the operator. Serialize across process restarts and simultaneous callers.
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return result{}, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return result{}, err
	}
	l := ledger{Recent: map[string]receipt{}, Blobs: map[string]lease{}}
	path := filepath.Join(dir, "model.json")
	b, err := os.ReadFile(path)
	if err == nil {
		if err = json.Unmarshal(b, &l); err != nil {
			return result{}, err
		}
	} else if !os.IsNotExist(err) {
		return result{}, err
	}
	epoch := now.Unix() / 86400
	for id, v := range l.Blobs {
		if v.EndEpoch <= epoch {
			delete(l.Blobs, id)
		}
	}
	for id, v := range l.Recent {
		if v.Until <= now.Unix() {
			delete(l.Recent, id)
		}
	}
	if req.Op == "read" {
		v, ok := l.Blobs[req.BlobID]
		if !ok {
			return result{}, errors.New("blob unavailable")
		}
		return result{BlobID: req.BlobID, Ciphertext: v.Ciphertext, EndEpoch: v.EndEpoch}, nil
	}
	until, err := ticketExpiry(key, req.Ticket, now.Unix())
	if err != nil {
		return result{}, err
	}
	ticketID := hash([]byte(req.Ticket))
	body, err := json.Marshal(req)
	if err != nil {
		return result{}, err
	}
	fp := hash(body)
	if saved, ok := l.Recent[ticketID]; ok {
		if saved.Fingerprint != fp {
			return result{}, errors.New("spent authorization")
		}
		return saved.Result, nil
	}
	var fee cost
	var res result
	if req.Op == "write" {
		if len(req.Ciphertext) != blobSize || req.BlobID != "" || req.Maintenance != "" || len(l.Blobs) >= maxLive {
			return result{}, errors.New("invalid backup or quota reached")
		}
		id, err := walrusID(dir, req.Ciphertext)
		if err != nil {
			return result{}, err
		}
		if _, exists := l.Blobs[id]; exists {
			return result{}, errors.New("already stored")
		}
		v := lease{req.Ciphertext, epoch + 2, rand.Text()}
		l.Blobs[id] = v
		res = result{BlobID: id, EndEpoch: v.EndEpoch, Maintenance: mac(key, network+"/maintain", id+"|"+v.Serial)}
		fee = cost{30_000_000, 10_000_000}
	} else {
		v, ok := l.Blobs[req.BlobID]
		if !ok || len(req.Ciphertext) != 0 || !hmac.Equal([]byte(req.Maintenance), []byte(mac(key, network+"/maintain", req.BlobID+"|"+v.Serial))) {
			return result{}, errors.New("inactive or unauthorized lease")
		}
		res = result{BlobID: req.BlobID}
		if req.Op == "renew" {
			if v.EndEpoch+2 > epoch+4 {
				return result{}, errors.New("renewal horizon exceeds four epochs")
			}
			v.EndEpoch += 2
			l.Blobs[req.BlobID] = v
			res.EndEpoch = v.EndEpoch
			fee = cost{20_000_000, 5_000_000}
		} else {
			delete(l.Blobs, req.BlobID)
			fee = cost{0, 2_000_000}
		}
	}
	if l.Spent.Frost > maxFrost-fee.Frost || l.Spent.Mist > maxMist-fee.Mist {
		return result{}, errors.New("sponsor budget exhausted")
	}
	l.Spent.Frost += fee.Frost
	l.Spent.Mist += fee.Mist
	l.Recent[ticketID] = receipt{fp, until, res}
	b, err = json.Marshal(l)
	if err != nil {
		return result{}, err
	}
	tmp, err := os.CreateTemp(dir, "commit-*")
	if err != nil {
		return result{}, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return result{}, err
	}
	if closeErr != nil {
		return result{}, closeErr
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return result{}, err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return result{}, err
	}
	defer directory.Close()
	return res, directory.Sync()
}
func run() error {
	dir := flag.String("local-state", "", "private simulator directory")
	keyFile := flag.String("local-key", "", "fixture service key file")
	flag.Parse()
	if *dir == "" || *keyFile == "" {
		return errors.New("supply isolated simulator state and key")
	}
	key, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil {
		return err
	}
	if len(raw) > 8192 {
		return errors.New("oversized operation")
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&req); err != nil {
		return errors.New("invalid storage operation")
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing request data")
	}
	res, err := update(*dir, key, req, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
