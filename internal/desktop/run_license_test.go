package desktop

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"slices"
	"testing"

	"github.com/mythologyli/zju-connect/hublicense"
)

func TestWorkerWithEmbeddedTrustRejectsUnauthenticatedStart(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{"issuer": "https://auth.example.test", "publicKeys": []string{
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rawKey})),
	}})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := hublicense.ParseEmbeddedTrust(base64.RawURLEncoding.EncodeToString(config))
	if err != nil {
		t.Fatal(err)
	}
	options := RunOptions{LicenseTrust: trust}
	for _, scenario := range []struct {
		name     string
		messages []Message
		exit     int
		response string
	}{
		{"capabilities", []Message{{Type: "capabilities_probe"}}, 0, "capabilities"},
		{"old start", []Message{{Type: "start", Config: &Config{}}}, 1, ""},
		{"invalid proof", []Message{{Type: "license_begin"}, {Type: "license_grant", LicenseProof: json.RawMessage(`{}`)}}, 1, "license_challenge"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var input, output bytes.Buffer
			for _, message := range scenario.messages {
				message.Version, message.Session = Version, "test-worker"
				if err := json.NewEncoder(&input).Encode(message); err != nil {
					t.Fatal(err)
				}
			}
			if got := RunWithOptions(&input, &output, options); got != scenario.exit {
				t.Fatalf("exit = %d, want %d", got, scenario.exit)
			}
			if scenario.response == "" {
				if output.Len() != 0 {
					t.Fatal("unauthorized worker entered the start path")
				}
				return
			}
			var response Message
			if err := json.NewDecoder(&output).Decode(&response); err != nil || response.Type != scenario.response {
				t.Fatalf("wrong worker response %q: %v", response.Type, err)
			}
			if scenario.response == "capabilities" && (!slices.Contains(response.Capabilities, licenseCapability) || !slices.Contains(response.Capabilities, "worker_v8")) {
				t.Fatal("worker v8 or embedded license capability missing")
			}
		})
	}
}
