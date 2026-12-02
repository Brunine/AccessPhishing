package crypto

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// testCipher builds a Cipher with a deterministic 64-hex-char master key (the
// same shape cmd/api loads from ARTIFACT_ENC_KEY).
func testCipher(t *testing.T) *Cipher {
	t.Helper()
	c, err := New(strings.Repeat("ab", 32)) // 64 hex chars = 32 bytes
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	return c
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	c := testCipher(t)
	tenant := uuid.New()
	pt := []byte(`{"fields":{"username":"victim","password":"hunter2"}}`)

	env, err := c.Encrypt(tenant, pt)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if strings.Contains(env, "victim") || strings.Contains(env, "hunter2") {
		t.Fatalf("plaintext leaked into envelope: %q", env)
	}
	got, err := c.Decrypt(tenant, env)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("roundtrip mismatch: want %q got %q", pt, got)
	}
}

func TestDecryptFailsForDifferentTenant(t *testing.T) {
	c := testCipher(t)
	// Per-tenant HKDF derivation: tenant B's key must not open tenant A's
	// envelope (house rule — tenants never share key material).
	a, b := uuid.New(), uuid.New()
	env, err := c.Encrypt(a, []byte("tenant-a-secret"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := c.Decrypt(b, env); err == nil {
		t.Fatal("decrypt with another tenant's key must fail")
	}
}

func TestDecryptFailsOnTamperedEnvelope(t *testing.T) {
	c := testCipher(t)
	tenant := uuid.New()
	env, err := c.Encrypt(tenant, []byte("capture payload"))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(env)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Flip one ciphertext byte (past the version+nonce prefix); GCM must
	// reject the forged tag instead of returning mangled plaintext.
	raw[len(raw)-1] ^= 0xFF
	if _, err := c.Decrypt(tenant, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tampered envelope must not decrypt")
	}
}

func TestDecryptRejectsMalformedEnvelopes(t *testing.T) {
	c := testCipher(t)
	tenant := uuid.New()
	cases := map[string]string{
		"not base64":  "!!!not-base64!!!",
		"bad version": base64.StdEncoding.EncodeToString([]byte{0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}),
		"too short":   base64.StdEncoding.EncodeToString([]byte{0x01, 1, 2}),
	}
	for name, env := range cases {
		if _, err := c.Decrypt(tenant, env); err == nil {
			t.Fatalf("%s: must fail, got success", name)
		}
	}
}

func TestNewRejectsBadMasterKey(t *testing.T) {
	if _, err := New("not-hex"); err == nil {
		t.Fatal("non-hex master key must fail")
	}
	if _, err := New("abcd"); err == nil {
		t.Fatal("wrong-length master key must fail")
	}
	if _, err := New(strings.Repeat("ab", 32)); err != nil {
		t.Fatalf("valid 64-hex key rejected: %v", err)
	}
}
