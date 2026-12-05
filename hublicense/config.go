package hublicense

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
)

func ParseEmbeddedTrust(encoded string) (*Trust, error) {
	if len(encoded) > encoding.EncodedLen(64<<10) {
		return nil, ErrLicense
	}
	var config struct {
		Issuer     string   `json:"issuer"`
		PublicKeys []string `json:"publicKeys"`
		// 多产品：构建配置可以声明本产品自己的许可约定。全部可选，
		// 缺省即 Connect Hub 的历史约定，旧构建不受影响。
		Audience      string   `json:"audience"`
		ServiceID     string   `json:"serviceId"`
		TokenType     string   `json:"tokenType"`
		Features      []string `json:"features"`
		BaseFeature   string   `json:"baseFeature"`
		MaxTTLSeconds int64    `json:"maxTtlSeconds"`
	}
	if !decodeObject(encoded, &config) || len(config.PublicKeys) < 1 || len(config.PublicKeys) > 4 {
		return nil, ErrLicense
	}
	issuer, err := url.Parse(config.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil ||
		issuer.Path != "" || issuer.RawPath != "" || issuer.String() != config.Issuer || strings.ContainsAny(config.Issuer, "?#") {
		return nil, ErrLicense
	}
	trust := &Trust{issuer: config.Issuer, keys: make(map[string]*rsa.PublicKey, len(config.PublicKeys))}
	for _, value := range config.PublicKeys {
		block, rest := pem.Decode([]byte(value))
		if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
			return nil, ErrLicense
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		key, valid := parsed.(*rsa.PublicKey)
		if err != nil || !valid || key.N == nil || key.N.Sign() <= 0 || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 ||
			key.E < 3 || key.E > (1<<31)-1 || key.E%2 == 0 {
			return nil, ErrLicense
		}
		canonical, err := json.Marshal(map[string]string{
			"kty": "RSA", "n": encoding.EncodeToString(key.N.Bytes()), "e": encoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		})
		if err != nil {
			return nil, ErrLicense
		}
		digest := sha256.Sum256(canonical)
		keyID := encoding.EncodeToString(digest[:])
		if trust.keys[keyID] != nil {
			return nil, ErrLicense
		}
		trust.keys[keyID] = key
	}
	if err := trust.configurePolicy(LeasePolicy{
		Audience:    config.Audience,
		ServiceID:   config.ServiceID,
		TokenType:   config.TokenType,
		Features:    config.Features,
		BaseFeature: config.BaseFeature,
		MaxTTL:      config.MaxTTLSeconds,
	}); err != nil {
		return nil, err
	}
	return trust, nil
}
