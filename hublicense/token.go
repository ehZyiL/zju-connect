package hublicense

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

const MaxTokenSize = 8 << 10

// tokenClockSkew is how far a licence may be dated in the future when the
// verifying process's clock runs behind the issuer's. Homes without a working
// time sync are routinely tens of seconds off, and a short-lived licence that
// is rejected for that reason would lock the desktop out of its own renewal.
const tokenClockSkew int64 = 120

var (
	ErrLicense = errors.New("invalid Connect Hub runtime license")
	encoding   = base64.RawURLEncoding.Strict()
	identifier = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type Claims struct {
	Issuer       string `json:"iss"`
	Audience     string `json:"aud"`
	Subject      string `json:"sub"`
	ServiceID    string `json:"service_id"`
	DeviceID     string `json:"device_id"`
	RunID        string `json:"run_id"`
	Confirmation struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
	DeviceJKT      string   `json:"device_jkt"`
	Features       []string `json:"features"`
	Sequence       int64    `json:"lease_seq"`
	PolicyRevision int64    `json:"policy_revision"`
	IssuedAt       int64    `json:"iat"`
	NotBefore      int64    `json:"nbf"`
	Expires        int64    `json:"exp"`
	ID             string   `json:"jti"`
}

func (claims Claims) Allows(feature string) bool {
	return slices.Contains(claims.Features, feature)
}

type Trust struct {
	issuer string
	keys   map[string]*rsa.PublicKey
}

func (trust *Trust) Verify(token string, now time.Time) (Claims, error) {
	if trust == nil || len(token) > MaxTokenSize || now.IsZero() {
		return Claims{}, ErrLicense
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrLicense
	}
	var header map[string]string
	if !decodeObject(parts[0], &header) || len(header) != 3 || header["alg"] != "RS256" ||
		header["typ"] != "connect-hub-license+jwt" {
		return Claims{}, ErrLicense
	}
	key := trust.keys[header["kid"]]
	if key == nil {
		return Claims{}, ErrLicense
	}
	signature, err := encoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return Claims{}, ErrLicense
	}
	var claims Claims
	if !decodeObject(parts[1], &claims) || !claims.valid(trust.issuer, now.Unix()) {
		return Claims{}, ErrLicense
	}
	return claims, nil
}

func (claims Claims) valid(issuer string, now int64) bool {
	if claims.Issuer != issuer || claims.Audience != "connect-hub-runtime" || claims.ServiceID != "connect-hub-desktop" || claims.Subject == "" ||
		!identifier.MatchString(claims.DeviceID) || !identifier.MatchString(claims.RunID) || !identifier.MatchString(claims.ID) ||
		!digestString(claims.DeviceJKT) || !digestString(claims.Confirmation.JKT) || claims.DeviceJKT == claims.Confirmation.JKT ||
		// The issuing service re-checks the user's policy on every licence, and its
		// revision grows with each administrator edit. Pin only that a revision was
		// present: pinning the initial value would revoke every client as soon as an
		// operator changed a device quota.
		claims.Sequence < 1 || claims.PolicyRevision < 1 || claims.IssuedAt < 1 || claims.IssuedAt > now+tokenClockSkew ||
		claims.NotBefore != claims.IssuedAt || claims.Expires <= now || claims.Expires-claims.IssuedAt > 4200 {
		return false
	}
	seen := make(map[string]bool, len(claims.Features))
	for _, feature := range claims.Features {
		if seen[feature] {
			return false
		}
		switch feature {
		case "desktop.use", "relay.share", "relay.join", "cleanup.run":
			seen[feature] = true
		default:
			return false
		}
	}
	return seen["desktop.use"]
}

func digestString(value string) bool {
	if len(value) != encoding.EncodedLen(sha256.Size) {
		return false
	}
	data, err := encoding.DecodeString(value)
	return err == nil && len(data) == sha256.Size
}

func decodeObject(encoded string, destination any) bool {
	raw, err := encoding.DecodeString(encoded)
	return err == nil && uniqueObject(raw) && json.Unmarshal(raw, destination) == nil
}

func uniqueObject(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		field, err := decoder.Token()
		name, valid := field.(string)
		folded := strings.ToLower(name)
		if err != nil || !valid || seen[folded] {
			return false
		}
		seen[folded] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil || (folded == "cnf" && !uniqueObject(value)) {
			return false
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}
