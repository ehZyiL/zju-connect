package hublicense

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"time"
)

type Challenge struct {
	Component string `json:"component"`
	Identity  string `json:"identity"`
	Operation string `json:"operation"`
	Nonce     string `json:"nonce"`
}

func NewChallenge(component, identity, operation string) (Challenge, error) {
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Challenge{}, err
	}
	challenge := Challenge{component, identity, operation, encoding.EncodeToString(nonce[:])}
	if !challenge.valid() {
		return Challenge{}, ErrLicense
	}
	return challenge, nil
}

type PublicKey struct {
	Curve string `json:"crv"`
	Type  string `json:"kty"`
	X     string `json:"x"`
	Y     string `json:"y"`
}

type Proof struct {
	License   string    `json:"license"`
	PublicKey PublicKey `json:"runPublicJwk"`
	Signature string    `json:"signature"`
}

func SignProof(challenge Challenge, license string, key *ecdsa.PrivateKey) (Proof, error) {
	if key == nil || key.Curve != elliptic.P256() || key.X == nil || key.Y == nil || !key.Curve.IsOnCurve(key.X, key.Y) ||
		key.D == nil || key.D.Sign() <= 0 || key.D.Cmp(key.Curve.Params().N) >= 0 {
		return Proof{}, ErrLicense
	}
	digest, err := challenge.digest(license)
	if err != nil {
		return Proof{}, err
	}
	first, second, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return Proof{}, err
	}
	var signature [64]byte
	first.FillBytes(signature[:32])
	second.FillBytes(signature[32:])
	return Proof{
		License: license, Signature: encoding.EncodeToString(signature[:]),
		PublicKey: PublicKey{"P-256", "EC", encoding.EncodeToString(key.X.FillBytes(make([]byte, 32))), encoding.EncodeToString(key.Y.FillBytes(make([]byte, 32)))},
	}, nil
}

func (trust *Trust) VerifyProof(challenge Challenge, proof Proof, now time.Time, feature string) (Claims, error) {
	claims, err := trust.Verify(proof.License, now)
	if err != nil || !claims.Allows(feature) {
		return Claims{}, ErrLicense
	}
	key, valid := proof.PublicKey.ecdsa()
	canonical, marshalErr := json.Marshal(proof.PublicKey)
	thumbprint := sha256.Sum256(canonical)
	if !valid || marshalErr != nil || claims.Confirmation.JKT != encoding.EncodeToString(thumbprint[:]) {
		return Claims{}, ErrLicense
	}
	digest, err := challenge.digest(proof.License)
	signature, decodeErr := encoding.DecodeString(proof.Signature)
	if err != nil || decodeErr != nil || len(signature) != 64 || !ecdsa.Verify(key, digest[:],
		new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return Claims{}, ErrLicense
	}
	return claims, nil
}

func (key PublicKey) ecdsa() (*ecdsa.PublicKey, bool) {
	if key.Curve != "P-256" || key.Type != "EC" || !digestString(key.X) || !digestString(key.Y) {
		return nil, false
	}
	xBytes, _ := encoding.DecodeString(key.X)
	yBytes, _ := encoding.DecodeString(key.Y)
	curve := elliptic.P256()
	public := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
	return public, curve.IsOnCurve(public.X, public.Y)
}

func (challenge Challenge) digest(license string) ([32]byte, error) {
	if !challenge.valid() || len(license) == 0 || len(license) > MaxTokenSize {
		return [32]byte{}, ErrLicense
	}
	licenseDigest := sha256.Sum256([]byte(license))
	payload, err := json.Marshal([]string{"connect-hub-component-proof-v1", challenge.Component, challenge.Identity,
		challenge.Operation, challenge.Nonce, encoding.EncodeToString(licenseDigest[:])})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func (challenge Challenge) valid() bool {
	return len(challenge.Component) > 0 && len(challenge.Component) <= 64 && len(challenge.Identity) > 0 && len(challenge.Identity) <= 128 &&
		len(challenge.Operation) > 0 && len(challenge.Operation) <= 64 && digestString(challenge.Nonce)
}
