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

// LeasePolicy 是一个产品的许可约定：受众、服务标识、允许的 feature 与上限。
// 零值表示沿用 Connect Hub 的历史约定（DefaultLeasePolicy），所以只支持一个
// 产品的旧构建不需要任何改动。
type LeasePolicy struct {
	Audience    string
	ServiceID   string
	TokenType   string
	Features    []string
	BaseFeature string
	MaxTTL      int64
}

const (
	legacyAudience   = "connect-hub-runtime"
	legacyServiceID  = "connect-hub-desktop"
	legacyTokenType  = "connect-hub-license+jwt"
	legacyMaxTTL     = int64(4200)
	legacyBaseFeatur = "desktop.use"
)

var legacyFeatures = []string{"desktop.use", "relay.share", "relay.join", "cleanup.run"}

func (policy LeasePolicy) withDefaults() LeasePolicy {
	if policy.Audience == "" {
		policy.Audience = legacyAudience
	}
	if policy.ServiceID == "" {
		policy.ServiceID = legacyServiceID
	}
	if policy.TokenType == "" {
		policy.TokenType = legacyTokenType
	}
	if len(policy.Features) == 0 {
		policy.Features = legacyFeatures
	}
	if policy.BaseFeature == "" {
		policy.BaseFeature = legacyBaseFeatur
	}
	if policy.MaxTTL <= 0 {
		policy.MaxTTL = legacyMaxTTL
	}
	return policy
}

// configurePolicy 校验并落库产品约定。值都由签名后的构建配置提供，仍然做
// 长度与字符集检查：一个错误的 audience 会让所有许可互认，必须在加载时失败。
func (trust *Trust) configurePolicy(policy LeasePolicy) error {
	policy = policy.withDefaults()
	if !validPolicyToken(policy.Audience, 120) || !validPolicyToken(policy.ServiceID, 120) ||
		!validPolicyToken(policy.TokenType, 120) || !validPolicyToken(policy.BaseFeature, 64) ||
		policy.MaxTTL < 60 || policy.MaxTTL > 86_400 || len(policy.Features) > 64 {
		return ErrLicense
	}
	seen := make(map[string]bool, len(policy.Features))
	for _, feature := range policy.Features {
		if !validPolicyToken(feature, 64) || seen[feature] {
			return ErrLicense
		}
		seen[feature] = true
	}
	if !seen[policy.BaseFeature] {
		return ErrLicense
	}
	policy.Features = slices.Clone(policy.Features)
	trust.policy = policy
	return nil
}

func validPolicyToken(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z', character >= '0' && character <= '9',
			character == '.', character == '-', character == '_', character == '+', character == '/':
		default:
			return false
		}
	}
	return true
}

type Trust struct {
	issuer string
	keys   map[string]*rsa.PublicKey
	policy LeasePolicy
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
		header["typ"] != trust.policyOrDefault().TokenType {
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
	if !decodeObject(parts[1], &claims) || !claims.valid(trust.issuer, now.Unix(), trust.policyOrDefault()) {
		return Claims{}, ErrLicense
	}
	return claims, nil
}

// policyOrDefault 让零值 Trust（测试里直接构造的）沿用历史约定。
func (trust *Trust) policyOrDefault() LeasePolicy {
	if len(trust.policy.Features) == 0 && trust.policy.ServiceID == "" {
		return LeasePolicy{}.withDefaults()
	}
	return trust.policy
}

func (claims Claims) valid(issuer string, now int64, policy LeasePolicy) bool {
	if claims.Issuer != issuer || claims.Audience != policy.Audience || claims.ServiceID != policy.ServiceID || claims.Subject == "" ||
		!identifier.MatchString(claims.DeviceID) || !identifier.MatchString(claims.RunID) || !identifier.MatchString(claims.ID) ||
		!digestString(claims.DeviceJKT) || !digestString(claims.Confirmation.JKT) || claims.DeviceJKT == claims.Confirmation.JKT ||
		// The issuing service re-checks the user's policy on every licence, and its
		// revision grows with each administrator edit. Pin only that a revision was
		// present: pinning the initial value would revoke every client as soon as an
		// operator changed a device quota.
		claims.Sequence < 1 || claims.PolicyRevision < 1 || claims.IssuedAt < 1 || claims.IssuedAt > now+tokenClockSkew ||
		claims.NotBefore != claims.IssuedAt || claims.Expires <= now || claims.Expires-claims.IssuedAt > policy.MaxTTL {
		return false
	}
	seen := make(map[string]bool, len(claims.Features))
	for _, feature := range claims.Features {
		if seen[feature] {
			return false
		}
		switch {
		case slices.Contains(policy.Features, feature):
			seen[feature] = true
		default:
			return false
		}
	}
	return seen[policy.BaseFeature]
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
