package hublicense

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// policyFixture 用给定配置键值构造一份带真公钥的 embedded trust，
// 返回 trust 和一个「按给定 audience/service_id/features 签发」的签名函数。
func policyFixture(t *testing.T, extra map[string]any) (*Trust, func(map[string]any) string, time.Time) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := json.Marshal(map[string]string{"kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(jwk)
	kid := base64.RawURLEncoding.EncodeToString(sum[:])
	config := map[string]any{
		"issuer":     "https://auth.example.com",
		"publicKeys": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))},
	}
	for name, value := range extra {
		config[name] = value
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ParseEmbeddedTrust(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		header := `{"alg":"RS256","kid":"` + kid + `","typ":"connect-hub-license+jwt"}`
		unsigned := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(payload)
		digest := sha256.Sum256([]byte(unsigned))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
	}
	return trust, sign, time.Unix(1800000000, 0)
}

func policyClaims(now time.Time, audience, serviceID string, features []string, ttl int64) map[string]any {
	return map[string]any{
		"iss": "https://auth.example.com", "aud": audience, "sub": "account", "service_id": serviceID,
		"device_id": "00000000-0000-4000-8000-000000000001", "run_id": "00000000-0000-4000-8000-000000000002",
		"cnf":        map[string]string{"jkt": base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		"device_jkt": base64.RawURLEncoding.EncodeToString(bytesOf(1, 32)),
		"features":   features, "lease_seq": 1, "policy_revision": 1,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Unix() + ttl,
		"jti": "00000000-0000-4000-8000-000000000003",
	}
}

func bytesOf(value byte, count int) []byte {
	out := make([]byte, count)
	for i := range out {
		out[i] = value
	}
	return out
}

// 第二个产品只换配置就能被内核接受：audience / service_id / feature 目录 /
// TTL 上限全部来自构建配置，不需要改内核代码。
func TestLeasePolicyFromBuildConfig(t *testing.T) {
	trust, sign, now := policyFixture(t, map[string]any{
		"audience":      "demo-studio-runtime",
		"serviceId":     "demo-studio-desktop",
		"features":      []string{"desktop.use", "studio.export"},
		"maxTtlSeconds": 1800,
	})
	valid := policyClaims(now, "demo-studio-runtime", "demo-studio-desktop", []string{"desktop.use", "studio.export"}, 1800)
	if _, err := trust.Verify(sign(valid), now); err != nil {
		t.Fatalf("product licence rejected: %v", err)
	}

	// Connect Hub 的 audience 不能再被接受：产品之间必须互不认账。
	wrongAudience := policyClaims(now, "connect-hub-runtime", "demo-studio-desktop", []string{"desktop.use"}, 1800)
	if _, err := trust.Verify(sign(wrongAudience), now); err == nil {
		t.Fatal("default audience accepted for a product that overrides it")
	}
	// 目录外的 feature 必须拒绝，而不是当成允许。
	unknownFeature := policyClaims(now, "demo-studio-runtime", "demo-studio-desktop", []string{"desktop.use", "relay.share"}, 1800)
	if _, err := trust.Verify(sign(unknownFeature), now); err == nil {
		t.Fatal("feature outside the configured catalogue was accepted")
	}
	// TTL 上限按产品生效。
	longTTL := policyClaims(now, "demo-studio-runtime", "demo-studio-desktop", []string{"desktop.use"}, 1801)
	if _, err := trust.Verify(sign(longTTL), now); err == nil {
		t.Fatal("lease longer than the configured max TTL was accepted")
	}
}

// 没有声明许可约定的配置必须与历史行为完全一致，否则老客户端会被新内核拒收。
func TestLeasePolicyDefaultsKeepLegacyBehaviour(t *testing.T) {
	trust, sign, now := policyFixture(t, nil)
	legacy := policyClaims(now, "connect-hub-runtime", "connect-hub-desktop", []string{"desktop.use", "relay.share"}, 4200)
	if _, err := trust.Verify(sign(legacy), now); err != nil {
		t.Fatalf("legacy licence rejected: %v", err)
	}
	tooLong := policyClaims(now, "connect-hub-runtime", "connect-hub-desktop", []string{"desktop.use"}, 4201)
	if _, err := trust.Verify(sign(tooLong), now); err == nil {
		t.Fatal("legacy TTL cap no longer enforced")
	}
	otherProduct := policyClaims(now, "demo-studio-runtime", "demo-studio-desktop", []string{"desktop.use"}, 1800)
	if _, err := trust.Verify(sign(otherProduct), now); err == nil {
		t.Fatal("default policy accepted another product's licence")
	}
}

// 配置错误必须在加载时失败，不能悄悄退化成默认值：一个拼错的 audience
// 会让两个产品的许可互认，而那种错误在运行期几乎查不出来。
func TestLeasePolicyRejectsInvalidConfiguration(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	parse := func(extra map[string]any) error {
		config := map[string]any{"issuer": "https://auth.example.com", "publicKeys": []string{pemKey}}
		for name, value := range extra {
			config[name] = value
		}
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ParseEmbeddedTrust(base64.RawURLEncoding.EncodeToString(raw))
		return err
	}
	for name, extra := range map[string]map[string]any{
		"audience with space":  {"audience": "connect hub runtime"},
		"service id uppercase": {"serviceId": "Demo-Studio"},
		"base feature absent":  {"features": []string{"relay.share"}},
		"duplicate features":   {"features": []string{"desktop.use", "desktop.use"}},
		"ttl too small":        {"maxTtlSeconds": 1},
		"ttl too large":        {"maxTtlSeconds": 999999},
		"empty feature name":   {"features": []string{"desktop.use", ""}},
	} {
		if err := parse(extra); err == nil {
			t.Fatalf("%s: invalid policy was accepted", name)
		}
	}
	// 反向确认：合法配置能通过，说明上面的失败来自校验而不是别的原因。
	if err := parse(map[string]any{"audience": "a-b_c.d", "features": []string{"desktop.use", "studio.export"}}); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
}
