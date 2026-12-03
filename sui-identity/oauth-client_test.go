package identity_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

const hostID = "synthetic-host"
const readScope = "profile:read"

type custody struct {
	ID, Controller string
	Revision       uint64 // Concluded Move scenario transaction. A real reader must use the finalized object version.
}
type clientGrant struct {
	Handle, Subject, Host, Resource, Scope string
	Expires                                time.Time
	Custody                                custody
}
type clientProfile struct {
	Name, Role, Subject string
	Handle              []byte
	Credential          webauthn.Credential
	Custody             custody
	Grant               clientGrant
}
type challenge struct {
	action  string
	session *webauthn.SessionData
}
type clientStore struct {
	mu                             sync.Mutex
	rp                             *webauthn.WebAuthn
	resource, scratch, initialRole string
	challenges                     map[string]challenge
}

// Hash all lookup keys so even an unverified discoverable handle is a single path component.
func (s *clientStore) dir(subject string) string {
	return filepath.Join(s.scratch, fmt.Sprintf("%x", sha256.Sum256([]byte(subject))))
}
func (s *clientStore) profile(subject string) string {
	return filepath.Join(s.dir(subject), "profile.json")
}
func (s *clientStore) snapshot(subject string) string {
	return filepath.Join(s.dir(subject), "snapshot.json")
}
func readJSON[T any](path string) (v T, err error) {
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	return
}
func saveJSON(path string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if err = os.WriteFile(path+".new", b, 0600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// Run the existing Move module in its unit-test VM with this verified browser's
// public address as the scenario sender. Publish nothing. Read back the actual UID.
func snapshotFor(ctx context.Context, scratch, controller string) ([]custody, error) {
	if !regexp.MustCompile("^0x[0-9a-f]{64}$").MatchString(controller) {
		return nil, errors.New("invalid controller")
	}
	pkg := filepath.Join(scratch, "model")
	for _, d := range []string{"sources", "tests"} {
		if err := os.MkdirAll(filepath.Join(pkg, d), 0700); err != nil {
			return nil, err
		}
	}
	for _, f := range []string{"Move.toml", "Move.lock", "sources/identity.move"} {
		b, err := os.ReadFile(filepath.Join("move", f))
		if err != nil {
			return nil, err
		}
		if err = os.WriteFile(filepath.Join(pkg, f), b, 0600); err != nil {
			return nil, err
		}
	}
	src, err := os.ReadFile("identity-snapshot.move.in")
	if err != nil {
		return nil, err
	}
	// Each scenario starts at the same synthetic transaction digest. Vary its test-only
	// object counter so independent signing keys receive distinct fixture identities.
	index, err := strconv.ParseUint(controller[2:17], 16, 64)
	if err != nil {
		return nil, err
	}
	fixture := strings.NewReplacer("CONTROLLER", controller, "FIXTURE_INDEX", strconv.FormatUint(index, 10)).Replace(string(src))
	if err = os.WriteFile(filepath.Join(pkg, "tests", "snapshot.move"), []byte(fixture), 0600); err != nil {
		return nil, err
	}
	config := filepath.Join(scratch, "move-config")
	if err = os.MkdirAll(config, 0700); err != nil {
		return nil, err
	}
	keyfile := filepath.Join(config, "empty.keystore")
	if err = os.WriteFile(keyfile, []byte("[]\n"), 0600); err != nil {
		return nil, err
	}
	yaml := fmt.Sprintf("keystore:\n  File: %s\nenvs:\n  - alias: local\n    rpc: \"http://127.0.0.1:9000\"\n    chain_id: \"00000000\"\nactive_env: local\nactive_address: null\n", keyfile)
	if err = os.WriteFile(filepath.Join(config, "client.yaml"), []byte(yaml), 0600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "sui", "move", "test", "--path", pkg, "--build-env", "local", "verified_browser_controller")
	cmd.Env = append(os.Environ(), "SUI_CONFIG_DIR="+config, "NO_COLOR=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("Move VM: %w: %s", err, out)
	}
	// Each VM observation prints the actual object address, controller and committed scenario step.
	pattern := regexp.MustCompile(`(?im)^\[debug\] @?0x([0-9a-f]{1,64})\s*\n\[debug\] @?0x([0-9a-f]{1,64})\s*\n\[debug\] ([0-9]+)(?:u64)?\s*$`)
	matches := pattern.FindAllStringSubmatch(string(out), -1)
	if len(matches) != 3 {
		return nil, fmt.Errorf("unexpected Move VM readback: %s", out)
	}
	var states []custody
	for _, m := range matches {
		rev, err := strconv.ParseUint(m[3], 10, 64)
		if err != nil {
			return nil, err
		}
		states = append(states, custody{fmt.Sprintf("0x%064s", m[1]), fmt.Sprintf("0x%064s", m[2]), rev})
	}
	if states[0].Controller != controller {
		return nil, errors.New("Move controller mismatch")
	}
	return states, nil
}

type ceremonyRequest struct {
	UID, Action string
	Credential  json.RawMessage
}

func (s *clientStore) begin(req ceremonyRequest) (any, error) {
	for k, c := range s.challenges {
		if time.Now().After(c.session.Expires) {
			delete(s.challenges, k)
		}
	}
	if req.UID == "" {
		return nil, errors.New("missing interaction")
	}
	var opts any
	var session *webauthn.SessionData
	var err error
	switch req.Action {
	case "register":
		user := &fixtureUser{handle: []byte(rand.Text())}
		opts, session, err = s.rp.BeginRegistration(user, webauthn.WithCredentialParameters([]protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		}))
	case "login":
		opts, session, err = s.rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	default:
		return nil, errors.New("unknown action")
	}
	if err == nil {
		s.challenges[req.UID] = challenge{req.Action, session}
	}
	return opts, err
}

func (s *clientStore) finish(ctx context.Context, req ceremonyRequest) (any, error) {
	c, ok := s.challenges[req.UID]
	delete(s.challenges, req.UID)
	if !ok || c.action != req.Action || time.Now().After(c.session.Expires) {
		return nil, errors.New("invalid ceremony")
	}
	if req.Action == "register" {
		subject := string(c.session.UserID)
		if _, err := os.Stat(s.profile(subject)); !os.IsNotExist(err) {
			return nil, errors.New("already enrolled")
		}
		user := &fixtureUser{handle: c.session.UserID}
		raw, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
		if err != nil {
			return nil, err
		}
		cred, err := s.rp.CreateCredential(user, *c.session, raw)
		if err != nil {
			return nil, err
		}
		controller, err := credentialAddress(cred.PublicKey)
		if err != nil {
			return nil, err
		}
		states, err := snapshotFor(ctx, s.dir(subject), controller)
		if err != nil {
			return nil, err
		}
		if err = saveJSON(filepath.Join(s.dir(subject), "vm-sequence.json"), states); err != nil {
			return nil, err
		}
		state := states[0]
		if err = saveJSON(s.snapshot(subject), state); err != nil {
			return nil, err
		}
		p := clientProfile{Name: "Synthetic reader", Role: s.initialRole, Subject: subject, Handle: user.handle, Credential: *cred, Custody: state}
		if err = saveJSON(s.profile(p.Subject), p); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	}
	raw, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		return nil, err
	}
	p, err := readJSON[clientProfile](s.profile(string(raw.Response.UserHandle)))
	if err != nil {
		return nil, errors.New("unknown local profile")
	}
	lookup := func(id, handle []byte) (webauthn.User, error) {
		if !bytes.Equal(id, p.Credential.ID) || !bytes.Equal(handle, p.Handle) {
			return nil, errors.New("unknown client credential")
		}
		return &fixtureUser{p.Handle, []webauthn.Credential{p.Credential}}, nil
	}
	_, verified, err := s.rp.ValidatePasskeyLogin(lookup, *c.session, raw)
	if err != nil {
		return nil, err
	}
	key, err := credentialAddress(verified.PublicKey)
	current, readErr := readJSON[custody](s.snapshot(p.Subject))
	if err != nil || readErr != nil || current != p.Custody || current.Controller != key || p.Role != "reader" {
		return nil, errors.New("client policy or custody unavailable")
	}
	p.Credential = *verified
	p.Grant = clientGrant{rand.Text(), p.Subject, hostID, s.resource, readScope, time.Now().Add(5 * time.Minute), current}
	if err = saveJSON(s.profile(p.Subject), p); err != nil {
		return nil, err
	}
	return map[string]string{"subject": p.Subject, "handle": p.Grant.Handle}, nil
}

func (s *clientStore) ceremonies(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var req ceremonyRequest
	if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	var result any
	var err error
	switch r.URL.Path {
	case "/interaction/begin":
		result, err = s.begin(req)
	case "/interaction/finish":
		result, err = s.finish(r.Context(), req)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		// Local fixture diagnostics. Never include WebAuthn responses or request headers.
		if strings.HasPrefix(err.Error(), "Move VM:") || strings.HasPrefix(err.Error(), "unexpected Move VM") {
			fmt.Fprintln(os.Stderr, err)
		}
		http.Error(w, "client declined ceremony", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
