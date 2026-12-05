package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// encodeBlob builds a synthetic SSH wire blob for an algorithm name this daemon
// does not know, so forward-compatibility paths can be tested without waiting
// for OpenSSH to ship a post-quantum signature key.
func encodeBlob(algo string, body []byte) string {
	var b bytes.Buffer
	writeStr := func(s []byte) {
		var l [4]byte
		l[0] = byte(len(s) >> 24)
		l[1] = byte(len(s) >> 16)
		l[2] = byte(len(s) >> 8)
		l[3] = byte(len(s))
		b.Write(l[:])
		b.Write(s)
	}
	writeStr([]byte(algo))
	writeStr(body)
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// lineFor converts a crypto public key into an authorized_keys line and then
// parses it with the package parser so tests exercise the real code path.
func lineFor(t *testing.T, priv any) Key {
	t.Helper()

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	key, err := ParseLine(line)
	if err != nil {
		t.Fatalf("parse generated key line: %v", err)
	}
	if key == nil {
		t.Fatal("generated key line parsed to nil")
	}
	return *key
}

func genRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate rsa %d: %v", bits, err)
	}
	return key
}

func TestKeyBitsRSA(t *testing.T) {
	for _, bits := range []int{2048, 3072} {
		k := lineFor(t, genRSA(t, bits))
		if k.Type != "ssh-rsa" {
			t.Fatalf("type = %q, want ssh-rsa", k.Type)
		}
		got, err := KeyBits(k)
		if err != nil {
			t.Fatalf("KeyBits: %v", err)
		}
		if got != bits {
			t.Errorf("rsa %d bits: got %d", bits, got)
		}
	}
}

func TestKeyBitsECDSA(t *testing.T) {
	cases := []struct {
		curve elliptic.Curve
		bits  int
	}{
		{elliptic.P256(), 256},
		{elliptic.P384(), 384},
		{elliptic.P521(), 521},
	}
	for _, c := range cases {
		priv, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa: %v", err)
		}
		k := lineFor(t, priv)
		got, err := KeyBits(k)
		if err != nil {
			t.Fatalf("KeyBits: %v", err)
		}
		if got != c.bits {
			t.Errorf("%s: got %d bits, want %d", k.Type, got, c.bits)
		}
	}
}

func TestKeyBitsEd25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	k := lineFor(t, priv)
	if k.Type != "ssh-ed25519" {
		t.Fatalf("type = %q", k.Type)
	}
	got, err := KeyBits(k)
	if err != nil {
		t.Fatalf("KeyBits: %v", err)
	}
	if got != 256 {
		t.Errorf("ed25519: got %d bits, want 256", got)
	}
}

func TestFilterWeakInactiveAcceptsAll(t *testing.T) {
	in := []Key{lineFor(t, genRSA(t, 2048))}
	kept, rejected, unchecked := FilterWeak(in, StrengthLimits{})
	if len(kept) != 1 || len(rejected) != 0 || len(unchecked) != 0 {
		t.Fatalf("inactive limits must accept all keys: kept=%d rejected=%v", len(kept), rejected)
	}
}

func TestFilterWeakPostQuantumPolicy(t *testing.T) {
	limits := StrengthLimits{RSAMinBits: 3072, ECMinBits: 384}

	rsa2048 := lineFor(t, genRSA(t, 2048))
	rsa3072 := lineFor(t, genRSA(t, 3072))

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	in := []Key{
		rsa2048,
		rsa3072,
		lineFor(t, p256),
		lineFor(t, p384),
		lineFor(t, ed),
	}

	kept, rejected, _ := FilterWeak(in, limits)

	if len(kept) != 2 {
		t.Fatalf("expected 2 kept keys (rsa-3072 and p-384), got %d: %v", len(kept), rejected)
	}
	if kept[0].Type != "ssh-rsa" || kept[1].Type != "ecdsa-sha2-nistp384" {
		t.Errorf("unexpected survivors: %s, %s", kept[0].Type, kept[1].Type)
	}
	if len(rejected) != 3 {
		t.Fatalf("expected 3 rejections, got %d", len(rejected))
	}
	for _, r := range rejected {
		if !strings.Contains(r, "minimum is") {
			t.Errorf("rejection reason missing minimum: %q", r)
		}
	}
}

func TestFilterWeakRejectsUnparseableMaterial(t *testing.T) {
	bad := Key{
		Raw:       "ssh-rsa AAAAB3Na",
		Canonical: "ssh-rsa AAAAB3Na",
		Type:      "ssh-rsa",
	}
	kept, rejected, unchecked := FilterWeak([]Key{bad}, StrengthLimits{RSAMinBits: 3072})
	if len(kept) != 0 {
		t.Errorf("expected unparseable key to be rejected, kept %d", len(kept))
	}
	if len(unchecked) != 0 {
		t.Errorf("a known algorithm that fails to decode must not count as unchecked: %v", unchecked)
	}
	if len(rejected) != 1 || !strings.Contains(rejected[0], "decode key material") {
		t.Errorf("expected decode error reason, got %v", rejected)
	}
}

// TestFilterWeakKeepsUnknownAlgorithm guards the interaction between
// key_strength and unknown_key_types: a strength floor must not silently
// defeat forward compatibility for algorithms this daemon cannot measure.
func TestFilterWeakKeepsUnknownAlgorithm(t *testing.T) {
	material := encodeBlob("ml-dsa-65", bytes.Repeat([]byte{0xAB}, 40))
	k := Key{Raw: "ml-dsa-65 " + material, Canonical: "ml-dsa-65 " + material, Type: "ml-dsa-65"}

	kept, rejected, unchecked := FilterWeak([]Key{k}, StrengthLimits{RSAMinBits: 3072, ECMinBits: 384})
	if len(kept) != 1 {
		t.Fatalf("unknown algorithm should be kept, got kept=%d rejected=%v", len(kept), rejected)
	}
	if len(rejected) != 0 {
		t.Errorf("expected no rejections, got %v", rejected)
	}
	if len(unchecked) != 1 || unchecked[0] != "ml-dsa-65" {
		t.Errorf("expected key reported as unchecked, got %v", unchecked)
	}
}

func TestStrengthLimitsValidate(t *testing.T) {
	if err := (StrengthLimits{RSAMinBits: -1}).Validate(); err == nil {
		t.Error("expected error for negative rsa_min_bits")
	}
	if err := (StrengthLimits{ECMinBits: -1}).Validate(); err == nil {
		t.Error("expected error for negative ec_min_bits")
	}
	if err := (StrengthLimits{RSAMinBits: MaxKeyBits + 1}).Validate(); err == nil {
		t.Error("expected error for oversized rsa_min_bits")
	}
	if err := (StrengthLimits{RSAMinBits: 3072, ECMinBits: 384}).Validate(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}
