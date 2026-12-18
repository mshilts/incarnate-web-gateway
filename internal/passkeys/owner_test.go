package passkeys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/mshilts/incarnate-web-gateway/internal/javawire"
)

type ownerJava struct {
	fakeJava
	proof map[string]string
}

func (f *ownerJava) ClaimPairing(context.Context, string) (javawire.PairingClaimResult, error) {
	return javawire.PairingClaimResult{Account: "owner", EnrollmentGrant: "enrollment"}, nil
}

func (f *ownerJava) UpdateCounter(_ context.Context, _, _ string, _ uint32, proof map[string]string) (javawire.CounterResult, error) {
	f.proof = proof
	return javawire.CounterResult{PrivilegedGrant: "login"}, nil
}

func (f *ownerJava) RegisterPasskeyWithGrant(_ context.Context, account, _ string, credential javawire.Credential, grant string) (javawire.RegisterResult, error) {
	if grant != "enrollment" || account != "owner" {
		return javawire.RegisterResult{}, ErrRejected
	}
	f.credentials = []javawire.Credential{credential}
	return javawire.RegisterResult{OK: true, PendingApproval: true}, nil
}

func TestOwnerCeremonies(t *testing.T) {
	ctx := context.Background()
	java := &ownerJava{}
	const origin = "https://play.inc-realm.com"
	const rp = "inc-realm.com"
	service, err := NewWebAuthnService(ServiceConfig{RPID: rp, RPName: "Incarnate", AllowedOrigins: []string{origin}}, java)
	if err != nil {
		t.Fatal(err)
	}
	registration, err := service.RegistrationOptions(ctx, RegistrationOptionsRequest{PairingToken: "pair", Label: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	creation := registration["publicKey"].(protocol.PublicKeyCredentialCreationOptions)
	if len(creation.Parameters) != 1 || creation.Parameters[0].Algorithm != -7 || creation.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatal("expected ES256 and required user verification")
	}
	id := registration["registrationId"].(string)
	if service.regPending[id].EnrollmentGrant != "enrollment" {
		t.Fatal("lost enrollment grant")
	}
	if _, err = service.SignupVerify(ctx, SignupVerifyRequest{RegistrationID: id, Response: json.RawMessage("{}")}); err != ErrRejected {
		t.Fatal("pairing accepted as signup")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cose, _ := hex.DecodeString("a5010203262001215820")
	cose = append(cose, key.X.FillBytes(make([]byte, 32))...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, key.Y.FillBytes(make([]byte, 32))...)
	b64 := javawire.EncodeBase64URL
	credentialID := b64([]byte("test-key"))
	registration, err = service.RegistrationOptions(ctx, RegistrationOptionsRequest{PairingToken: "second", Label: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	creation = registration["publicKey"].(protocol.PublicKeyCredentialCreationOptions)
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "origin": origin, "challenge": b64(creation.Challenge), "crossOrigin": false})
	rpHash := sha256.Sum256([]byte(rp))
	auth := append(rpHash[:], 0x5d, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = append(auth, 0, 8)
	auth = append(auth, []byte("test-key")...)
	auth = append(auth, cose...)
	attestation, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"id": credentialID, "rawId": credentialID, "type": "public-key",
		"response": map[string]string{"clientDataJSON": b64(client), "attestationObject": b64(attestation)}})
	pending, err := service.RegistrationVerify(ctx, RegistrationVerifyRequest{RegistrationID: registration["registrationId"].(string), Response: raw})
	if err != nil {
		t.Fatal(err)
	}
	if !pending.PendingApproval || pending.PrivilegedGrant != "" || len(java.credentials) != 1 || java.credentials[0].PublicKeyCOSE != b64(cose) {
		t.Fatal("pending owner credential was not forwarded as canonical ES256 COSE")
	}
	for _, name := range []string{"", "owner"} {
		login, err := service.LoginOptions(ctx, LoginOptionsRequest{Account: name})
		if err != nil {
			t.Fatal(err)
		}
		request := login["publicKey"].(protocol.PublicKeyCredentialRequestOptions)
		challenge := b64(request.Challenge)
		client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "origin": origin, "challenge": challenge, "crossOrigin": false})
		rpHash := sha256.Sum256([]byte(rp))
		auth := append(rpHash[:], 29, 0, 0, 0, 0)
		clientHash := sha256.Sum256(client)
		digest := sha256.Sum256(append(auth, clientHash[:]...))
		signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"id": credentialID, "rawId": credentialID, "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(signature), "userHandle": b64([]byte("owner"))}})
		req := LoginVerifyRequest{LoginID: login["loginId"].(string), Response: raw}
		result, err := service.LoginVerify(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if result.Account != "owner" || result.PrivilegedGrant != "login" || java.proof["challenge"] != challenge || java.proof["clientDataJSON"] != b64(client) || java.proof["authenticatorData"] != b64(auth) || java.proof["assertionSignature"] != b64(signature) {
			t.Fatal("owner assertion did not round-trip")
		}
		if _, err = service.LoginVerify(ctx, req); err == nil {
			t.Fatal("login replay accepted")
		}
	}
}
