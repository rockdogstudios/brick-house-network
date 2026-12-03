package identity_test

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/blake2b"
)

var localLedger = flag.Bool("brickhouse-local-ledger", false, "exercise the disposable local Sui node and faucet")

type fixtureUser struct {
	handle      []byte
	credentials []webauthn.Credential
}

func (u *fixtureUser) WebAuthnID() []byte                         { return u.handle }
func (u *fixtureUser) WebAuthnName() string                       { return "reader@example.test" }
func (u *fixtureUser) WebAuthnDisplayName() string                { return "Synthetic reader" }
func (u *fixtureUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func TestBrowserPasskeySignIn(t *testing.T) {
	const domain = "member.client.test"
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: time.Minute}
	rp, err := webauthn.New(&webauthn.Config{
		RPID:          domain,
		RPDisplayName: "Client MCP (local proof)",
		RPOrigins:     []string{"https://" + domain},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The fixture supplies the already-authorized enrollment of one synthetic subject.
	user := &fixtureUser{handle: []byte(rand.Text())}
	create, enrollment, err := rp.BeginRegistration(user, webauthn.WithCredentialParameters([]protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	}))
	if err != nil {
		t.Fatal(err)
	}

	// Exchange ceremony options and responses with the disposable browser over pipes.
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bun", "--no-env-file", "browser.ts")
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		// EOF lets the driver close Chromium even when verification fails.
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	}()
	requests, responses := json.NewEncoder(stdin), json.NewDecoder(stdout)
	if err := requests.Encode(create); err != nil {
		t.Fatal(err)
	}
	var observed struct {
		Registration json.RawMessage
		SuiAddress   string
	}
	if err := responses.Decode(&observed); err != nil {
		t.Fatal(err)
	}
	registration, err := protocol.ParseCredentialCreationResponseBytes(observed.Registration)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := rp.CreateCredential(user, *enrollment, registration)
	if err != nil {
		t.Fatal(err)
	}
	address, err := credentialAddress(credential.PublicKey)
	if err != nil || observed.SuiAddress != address {
		t.Fatal("SDK and enrolled key addresses differ")
	}
	user.credentials = []webauthn.Credential{*credential}

	get, signIn, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}
	if err := requests.Encode(get); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	if err := responses.Decode(&raw); err != nil {
		t.Fatal(err)
	}
	assertion, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(id, handle []byte) (webauthn.User, error) {
		if bytes.Equal(user.handle, handle) && bytes.Equal(credential.ID, id) {
			return user, nil
		}
		return nil, errors.New("unknown fixture credential")
	}
	subject, verified, err := rp.ValidatePasskeyLogin(lookup, *signIn, assertion)
	if err != nil {
		t.Fatal(err)
	}
	if subject != user || !bytes.Equal(verified.ID, credential.ID) {
		t.Fatal("sign-in did not resolve the enrolled subject")
	}
	if *localLedger {
		if err := requests.Encode(map[string]string{"operation": "local-transfer"}); err != nil {
			t.Fatal(err)
		}
		var result struct{ Sender, Digest string }
		if err := responses.Decode(&result); err != nil {
			t.Fatal(err)
		}
		if result.Sender != observed.SuiAddress || result.Digest == "" {
			t.Fatal("local transfer receipt does not identify the enrolled sender and transaction")
		}
		t.Logf("Verified passkey transfer on the local validator, digest %s", result.Digest)
	}
}

// SIP-9 hashes the scheme byte and compressed SEC1 key. Only verified ES256 registration keys enter here.
func credentialAddress(cose []byte) (string, error) {
	parsed, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return "", err
	}
	key, ok := parsed.(webauthncose.EC2PublicKeyData)
	if !ok || key.Algorithm != int64(webauthncose.AlgES256) {
		return "", errors.New("expected ES256")
	}
	public, err := key.ToECDSA()
	if err != nil {
		return "", err
	}
	compressed := elliptic.MarshalCompressed(elliptic.P256(), public.X, public.Y)
	address := blake2b.Sum256(append([]byte{0x06}, compressed...))
	return "0x" + hex.EncodeToString(address[:]), nil
}
