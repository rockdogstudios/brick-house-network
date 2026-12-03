package identity_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func serviceKey(t *testing.T) jose.JSONWebKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	return jose.JSONWebKey{Key: key, KeyID: rand.Text(), Algorithm: "ES256", Use: "sig"}
}

// Both HTTPS origins use this single-test trust anchor. Chromium pins its SPKI.
// Cookie hosts differ, and the user's authenticator belongs only to localhost.
func localTLS(t *testing.T, dir string) (tls.Certificate, *http.Client, string, string) {
	key := serviceKey(t).Key.(*ecdsa.PrivateKey)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(t, err)
	parsed, err := x509.ParseCertificate(der)
	check(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	ca := filepath.Join(dir, "tls-ca.pem")
	check(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	sum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, client, ca, base64.StdEncoding.EncodeToString(sum[:])
}
func startHTTPS(t *testing.T, h http.Handler, cert tls.Certificate) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
func proxySocket(sock string) http.Handler {
	return &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.URL.Scheme, r.Out.URL.Host = "http", "fixture"
		r.Out.Host = r.In.Host
		r.Out.Header.Set("X-Forwarded-Proto", "https")
	}, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}
func peer(t *testing.T, ctx context.Context, cfg map[string]any, ca, dir string) func() {
	script, err := filepath.Abs("oauth-peer.ts")
	check(t, err)
	cmd := exec.CommandContext(ctx, "bun", "--no-env-file", script)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "NODE_EXTRA_CA_CERTS=" + ca}
	cmd.Stderr = os.Stderr
	b, err := json.Marshal(cfg)
	check(t, err)
	cmd.Stdin = bytes.NewReader(b)
	out, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	stop := sync.OnceFunc(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	t.Cleanup(stop)
	line, err := bufio.NewReader(out).ReadString('\n')
	check(t, err)
	if strings.TrimSpace(line) != "ready" {
		t.Fatal("peer failed to start")
	}
	return stop
}

type accessClaims struct {
	jwt.Claims
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	Handle   string `json:"grant_handle"`
}

func (s *clientStore) verify(resourceIssuer string, key jose.JSONWebKey) auth.TokenVerifier {
	return func(_ context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
		tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil || len(tok.Headers) != 1 || tok.Headers[0].KeyID != key.KeyID || tok.Headers[0].ExtraHeaders[jose.HeaderType] != "at+jwt" {
			return nil, auth.ErrInvalidToken
		}
		var c accessClaims
		var fields map[string]any
		if err = tok.Claims(key.Key, &c, &fields); err != nil {
			return nil, auth.ErrInvalidToken
		}
		now := time.Now()
		if c.ValidateWithLeeway(jwt.Expected{Issuer: resourceIssuer, AnyAudience: jwt.Audience{s.resource}, Time: now}, 0) != nil ||
			len(c.Audience) != 1 || c.Subject == "" || c.ID == "" || c.Expiry == nil || c.IssuedAt == nil || !c.Expiry.Time().After(now) ||
			c.Expiry.Time().Sub(c.IssuedAt.Time()) > 5*time.Minute || c.ClientID != hostID || c.Scope != readScope || c.Handle == "" {
			return nil, auth.ErrInvalidToken
		}
		// Verify the disclosure inventory of the actual signed access token.
		for k := range fields {
			switch k {
			case "iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "grant_handle":
			default:
				return nil, auth.ErrInvalidToken
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		p, err := readJSON[clientProfile](s.profile(c.Subject))
		current, chainErr := readJSON[custody](s.snapshot(c.Subject))
		g := p.Grant
		if err != nil || chainErr != nil || p.Role != "reader" || p.Subject != c.Subject || g.Subject != c.Subject ||
			g.Handle != c.Handle || g.Host != c.ClientID || g.Resource != s.resource || g.Scope != c.Scope || !g.Expires.After(now) ||
			current.ID == "" || current != p.Custody || current != g.Custody {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: c.Subject, Scopes: []string{c.Scope}, Expiration: c.Expiry.Time()}, nil
	}
}
func resourceServer(s *clientStore, issuer string, key jose.JSONWebKey, meta string) http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "synthetic-client-mcp", Version: "1"}, nil)
	type profileReply struct {
		Name string `json:"name"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "read_my_profile", Description: "Read your profile at the synthetic client."},
		func(_ context.Context, r *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, profileReply, error) {
			p, err := readJSON[clientProfile](s.profile(r.Extra.TokenInfo.UserID))
			if err != nil || r.Extra.TokenInfo.UserID != p.Subject {
				return nil, profileReply{}, errors.New("profile unavailable")
			}
			return nil, profileReply{p.Name}, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	return auth.RequireBearerToken(s.verify(issuer, key), &auth.RequireBearerTokenOptions{ResourceMetadataURL: meta, Scopes: []string{readScope}})(handler)
}

func TestLocalOAuthMCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	// Unix-domain sockets have a short pathname limit, including when TMPDIR is long.
	dir, err := os.MkdirTemp("/tmp", "bh-oauth-")
	check(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cert, hc, ca, spki := localTLS(t, dir)
	clientMux := http.NewServeMux()
	clientTLS := startHTTPS(t, clientMux, cert)
	clientOrigin := strings.Replace(clientTLS.URL, "127.0.0.1", "localhost", 1)
	brokerSock := filepath.Join(dir, "broker.sock")
	broker := startHTTPS(t, proxySocket(brokerSock), cert).URL
	hostResult := make(chan url.Values, 1)
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cb" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		hostResult <- q
		if q.Get("error") != "" {
			fmt.Fprint(w, "Profile access declined.")
			return
		}
		fmt.Fprint(w, "Profile access authorized.")
	}))
	defer host.Close()
	redirect := host.URL + "/cb"
	credentialTimeout := webauthn.TimeoutConfig{Enforce: true, Timeout: time.Minute}
	rp, err := webauthn.New(&webauthn.Config{RPID: "localhost", RPDisplayName: "Synthetic client MCP", RPOrigins: []string{clientOrigin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired},
		AttestationPreference:  protocol.PreferNoAttestation, Timeouts: webauthn.TimeoutsConfig{Login: credentialTimeout, Registration: credentialTimeout}})
	check(t, err)
	store := &clientStore{rp: rp, scratch: dir, initialRole: "reader", resource: clientOrigin + "/mcp", challenges: map[string]challenge{}}
	ceremonySock := filepath.Join(dir, "ceremony.sock")
	ln, err := net.Listen("unix", ceremonySock)
	check(t, err)
	private := &http.Server{Handler: http.HandlerFunc(store.ceremonies)}
	go private.Serve(ln)
	t.Cleanup(func() { _ = private.Close() })
	idpSock := filepath.Join(dir, "idp.sock")
	clientMux.Handle("/", proxySocket(idpSock))
	secret := rand.Text() + rand.Text()
	clientConfig := map[string]any{"role": "client", "client": clientOrigin, "broker": broker, "jwk": serviceKey(t),
		"socket": idpSock, "ceremonySocket": ceremonySock, "upstreamSecret": secret}
	peer(t, ctx, clientConfig, ca, dir)
	brokerDir := filepath.Join(dir, "broker")
	check(t, os.Mkdir(brokerDir, 0700))
	brokerConfig := map[string]any{"role": "broker", "client": clientOrigin, "broker": broker, "jwk": serviceKey(t),
		"socket": brokerSock, "redirect": redirect, "upstreamSecret": secret}
	stopBroker := peer(t, ctx, brokerConfig, ca, brokerDir)
	// Provision the static trusted issuer, then retrieve its advertised verification key.
	get := func(addr string, data any) {
		response, err := hc.Get(addr)
		check(t, err)
		defer response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatalf("metadata HTTP %d", response.StatusCode)
		}
		check(t, json.NewDecoder(response.Body).Decode(data))
	}
	var discovery struct {
		Issuer string
		JWKS   string `json:"jwks_uri"`
	}
	get(broker+"/.well-known/oauth-authorization-server", &discovery)
	if discovery.Issuer != broker || !strings.HasPrefix(discovery.JWKS, broker+"/") {
		t.Fatal("unexpected issuer metadata")
	}
	var keys jose.JSONWebKeySet
	get(discovery.JWKS, &keys)
	if len(keys.Keys) != 1 || !keys.Keys[0].IsPublic() {
		t.Fatal("expected exactly one public verification key")
	}
	metaPath := "/.well-known/oauth-protected-resource/mcp"
	clientMux.Handle(metaPath, auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: store.resource, AuthorizationServers: []string{broker}, ScopesSupported: []string{readScope}, BearerMethodsSupported: []string{"header"}}))
	clientMux.Handle("/mcp", resourceServer(store, broker, keys.Keys[0], clientOrigin+metaPath))
	browser := exec.CommandContext(ctx, "bun", "--no-env-file", "oauth-browser.ts")
	browser.Env = append(os.Environ(), "FIXTURE_SPKI="+spki)
	browser.Stderr = os.Stderr
	in, err := browser.StdinPipe()
	check(t, err)
	out, err := browser.StdoutPipe()
	check(t, err)
	check(t, browser.Start())
	defer func() {
		_ = in.Close()
		if err := browser.Wait(); err != nil && !t.Failed() {
			t.Error(err)
		}
	}()
	lines := bufio.NewReader(out)
	runHost := func(action string) (clientProfile, string) {
		declined := false
		handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{Client: hc,
			PreregisteredClient: &oauthex.ClientCredentials{ClientID: hostID}, RedirectURL: redirect,
			AuthorizationCodeFetcher: func(ctx context.Context, a *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
				u, err := url.Parse(a.URL)
				if err != nil || u.Scheme+"://"+u.Host != broker || u.Query().Get("resource") != store.resource ||
					u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("state") == "" {
					return nil, errors.New("unexpected host authorization parameters")
				}
				if err = json.NewEncoder(in).Encode(map[string]any{"url": a.URL, "action": action, "redirect": redirect, "client": clientOrigin}); err != nil {
					return nil, err
				}
				line, err := lines.ReadString('\n')
				if err != nil || line != "complete\n" {
					return nil, errors.New("browser ceremony did not complete")
				}
				select {
				case r := <-hostResult:
					if r.Get("iss") != broker || r.Get("state") != u.Query().Get("state") {
						return nil, errors.New("wrong issuer or state in callback")
					}
					if action == "decline" && r.Get("error") == "access_denied" && r.Get("code") == "" {
						declined = true
						return nil, errors.New("user declined authorization")
					}
					if r.Get("error") != "" || r.Get("code") == "" {
						return nil, errors.New("authorization failed")
					}
					return &auth.AuthorizationResult{Code: r.Get("code"), State: r.Get("state"), Iss: r.Get("iss")}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}})
		check(t, err)
		c := mcp.NewClient(&mcp.Implementation{Name: hostID, Version: "1"}, nil)
		session, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: store.resource, HTTPClient: hc, OAuthHandler: handler}, nil)
		if action == "decline" {
			if !declined || err == nil || session != nil {
				t.Fatal("expected a bound access_denied callback and no MCP session")
			}
			return clientProfile{}, ""
		}
		check(t, err)
		defer session.Close()
		tools, err := session.ListTools(ctx, nil)
		check(t, err)
		if len(tools.Tools) != 1 || tools.Tools[0].Name != "read_my_profile" {
			t.Fatal("missing advertised tool")
		}
		reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_my_profile", Arguments: map[string]any{}})
		check(t, err)
		if reply.IsError || len(reply.Content) != 1 {
			t.Fatal("MCP profile read failed")
		}
		var profile struct{ Name string }
		content, ok := reply.Content[0].(*mcp.TextContent)
		if !ok || json.Unmarshal([]byte(content.Text), &profile) != nil || profile.Name != "Synthetic reader" {
			t.Fatal("incorrect client profile")
		}
		src, err := handler.TokenSource(ctx)
		check(t, err)
		token, err := src.Token()
		check(t, err)
		if token.RefreshToken != "" {
			t.Fatal("unexpected refresh token")
		}
		info, err := store.verify(broker, keys.Keys[0])(ctx, token.AccessToken, nil)
		check(t, err)
		p, err := readJSON[clientProfile](store.profile(info.UserID))
		check(t, err)
		return p, token.AccessToken
	}
	// Direct visits cannot start registration outside an authenticated OAuth interaction.
	for _, entry := range []string{broker + "/signup", clientOrigin + "/interaction", clientOrigin + "/welcome"} {
		resp, err := hc.Get(entry)
		check(t, err)
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("unexpected standalone entry status %d", resp.StatusCode)
		}
	}
	runHost("decline")
	t.Log("Declining before enrollment returned access_denied with the original state and issuer, without opening an MCP session.")
	first, token := runHost("enroll")
	if first.Role != "reader" {
		t.Fatal("unexpected client role")
	}
	noAccess := first
	noAccess.Role = ""
	check(t, saveJSON(store.profile(first.Subject), noAccess))
	if _, err = store.verify(broker, keys.Keys[0])(ctx, token, nil); err == nil {
		t.Fatal("identity creation granted access without a client role")
	}
	check(t, saveJSON(store.profile(first.Subject), first))
	t.Log("Client-initiated sign-up used no invitation. Standalone visits could not start enrollment, and a profile without the client role could not read.")

	t.Log("Enrolled a resident ES256 passkey, verified user presence and verification, completed both authorization code flows and read Synthetic reader through the Go MCP SDK.")
	verify := store.verify(broker, keys.Keys[0])
	_, err = verify(ctx, token, nil)
	check(t, err)
	store.mu.Lock()
	revoked := first
	revoked.Grant = clientGrant{}
	err = saveJSON(store.profile(first.Subject), revoked)
	store.mu.Unlock()
	check(t, err)
	expectUnauthorized := func(bearer string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", store.resource, nil)
		check(t, err)
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := hc.Do(req)
		check(t, err)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected client denial, got HTTP %d", resp.StatusCode)
		}
	}
	expectUnauthorized(token)
	stopBroker()
	files, err := os.ReadDir(brokerDir)
	check(t, err)
	if len(files) != 0 {
		t.Fatal("broker wrote to its working directory")
	}
	check(t, os.Remove(brokerSock))
	peer(t, ctx, brokerConfig, ca, brokerDir)
	second, renewed := runHost("signin")
	if second.Subject != first.Subject || second.Custody != first.Custody || second.Name != first.Name ||
		!bytes.Equal(second.Credential.ID, first.Credential.ID) || second.Grant.Handle == first.Grant.Handle {
		t.Fatal("returning client identity or grant mismatch")
	}
	t.Logf("Revocation returned HTTP 401. After a broker process restart the same passkey read the same profile and Move VM identity %s with a fresh client grant.", second.Custody.ID)
	// Advance the model feed through the actual snapshots from this browser's Move scenario.
	states, err := readJSON[[]custody](filepath.Join(store.dir(first.Subject), "vm-sequence.json"))
	check(t, err)
	if len(states) != 3 || states[0] != second.Custody || states[1].ID != states[0].ID ||
		states[2].ID != states[0].ID || states[1].Controller != states[0].Controller ||
		states[2].Controller == states[0].Controller || !(states[0].Revision < states[1].Revision && states[1].Revision < states[2].Revision) {
		t.Fatal("unexpected identity history from the Move VM")
	}
	for _, state := range states[1:] {
		check(t, saveJSON(store.snapshot(first.Subject), state))
		expectUnauthorized(renewed)
	}
	p, err := readJSON[clientProfile](store.profile(first.Subject))
	check(t, err)
	if p.Subject != second.Subject || p.Custody.ID != states[2].ID || p.Name != second.Name {
		t.Fatal("recovery lost client history")
	}
	t.Log("The client's previous grant was refused after nomination and after the designated backup recovered the same object in the VM. The client profile persisted.")
	newUser, _ := runHost("enroll")
	if newUser.Subject == first.Subject || newUser.Custody.ID == first.Custody.ID || bytes.Equal(newUser.Credential.ID, first.Credential.ID) {
		t.Fatal("separate users shared an identity or local profile")
	}
	t.Log("A second synthetic user enrolled through the same registered client with a distinct credential, local profile and VM identity.")
}
