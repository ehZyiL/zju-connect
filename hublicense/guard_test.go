package hublicense

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestGuardProofRenewalAndExpiry(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	runKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://auth.example.test"
	trust := &Trust{issuer: issuer, keys: map[string]*rsa.PublicKey{"signing": &issuerKey.PublicKey}}
	guard := NewGuard(trust, "worker", "hub-worker-session", "desktop.use")
	now := time.Unix(1800000000, 0)
	guard.now = func() time.Time { return now }
	if guard.AcceptsNewWork() {
		t.Fatal("guard granted work without a license")
	}
	makeProof := func(challenge Challenge, seq int64, expires time.Time) Proof {
		t.Helper()
		example, err := SignProof(challenge, "placeholder", runKey)
		if err != nil {
			t.Fatal(err)
		}
		encodedKey, err := json.Marshal(example.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		jkt := sha256.Sum256(encodedKey)
		claims := map[string]any{
			"iss": issuer, "aud": "connect-hub-runtime", "sub": "account", "service_id": "connect-hub-desktop",
			"device_id": "00000000-0000-4000-8000-000000000001", "run_id": "00000000-0000-4000-8000-000000000002",
			"cnf": map[string]string{"jkt": encoding.EncodeToString(jkt[:])}, "device_jkt": encoding.EncodeToString(make([]byte, 32)),
			"features": []string{"desktop.use"}, "lease_seq": seq, "policy_revision": 1,
			"iat": now.Unix(), "nbf": now.Unix(), "exp": expires.Unix(), "jti": "00000000-0000-4000-8000-000000000003",
		}
		jsonClaims, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		message := encoding.EncodeToString([]byte(`{"alg":"RS256","kid":"signing","typ":"connect-hub-license+jwt"}`)) + "." + encoding.EncodeToString(jsonClaims)
		digest := sha256.Sum256([]byte(message))
		signature, err := rsa.SignPKCS1v15(rand.Reader, issuerKey, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		proof, err := SignProof(challenge, message+"."+encoding.EncodeToString(signature), runKey)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	challenge, err := guard.Challenge()
	if err != nil || challenge.Operation != "start" {
		t.Fatalf("invalid initial challenge: %v", err)
	}
	expires := now.Add(time.Minute)
	proof := makeProof(challenge, 1, expires)
	if err := guard.Accept(proof); err != nil || !guard.AcceptsNewWork() {
		t.Fatalf("accepted license: %v", err)
	}
	guard.Pause()
	if guard.AcceptsNewWork() {
		t.Fatal("pause did not close admission")
	}
	if err := guard.Accept(proof); !errors.Is(err, ErrLicense) {
		t.Fatalf("replayed proof returned %v", err)
	}
	challenge, err = guard.Challenge()
	if err != nil || challenge.Operation != "renew" {
		t.Fatalf("invalid renewal challenge: %v", err)
	}
	if err := guard.Accept(makeProof(challenge, 1, expires)); !errors.Is(err, ErrLicense) {
		t.Fatalf("reused sequence returned %v", err)
	}
	challenge, err = guard.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	expires = now.Add(2 * time.Second)
	if err := guard.Accept(makeProof(challenge, 2, expires)); err != nil || !guard.AcceptsNewWork() {
		t.Fatalf("replacement license: %v", err)
	}
	now = expires
	if guard.AcceptsNewWork() {
		t.Fatal("expired guard still admitted new work")
	}
	if _, err := guard.Challenge(); !errors.Is(err, ErrLicense) {
		t.Fatalf("expired guard issued a challenge: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	life, end := context.WithCancel(ctx)
	defer end()
	go guard.Monitor(life, end)
	select {
	case <-life.Done():
		if ctx.Err() != nil {
			t.Fatal("monitor did not cancel at expiry")
		}
	case <-ctx.Done():
		t.Fatal("monitor did not cancel at expiry")
	}
}
