package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseLineUnknownTypeRejectedByDefault(t *testing.T) {
	line := "ml-dsa-65 " + encodeBlob("ml-dsa-65", bytes.Repeat([]byte{0x01}, 48))
	if _, err := ParseLine(line); err == nil {
		t.Fatal("expected unknown algorithm to be dropped under the default strict policy")
	}
}

func TestParseLineUnknownTypeAcceptedWhenEnabled(t *testing.T) {
	line := "ml-dsa-65 " + encodeBlob("ml-dsa-65", bytes.Repeat([]byte{0x01}, 48))

	k, err := ParseLineWithOptions(line, Options{AllowUnknownTypes: true})
	if err != nil {
		t.Fatalf("ParseLineWithOptions: %v", err)
	}
	if k == nil {
		t.Fatal("expected a key, got nil")
	}
	if k.Type != "ml-dsa-65" {
		t.Errorf("type = %q, want ml-dsa-65", k.Type)
	}
	if IsValidKeyType(k.Type) {
		t.Error("ml-dsa-65 must not be reported as a known type")
	}
}

func TestParseLineUnknownTypePreservesOptionsAndComment(t *testing.T) {
	material := encodeBlob("ml-dsa-87", bytes.Repeat([]byte{0x02}, 48))
	line := "from=\"10.0.0.5\" ml-dsa-87 " + material + " admin@example"

	k, err := ParseLineWithOptions(line, Options{AllowUnknownTypes: true})
	if err != nil {
		t.Fatalf("ParseLineWithOptions: %v", err)
	}
	// The option prefix must survive verbatim in Raw so sshd still sees it.
	if !strings.HasPrefix(k.Raw, "from=\"10.0.0.5\"") {
		t.Errorf("option prefix lost from Raw: %q", k.Raw)
	}
	// Canonical is used for dedup and must key on algorithm + material.
	if k.Canonical != "ml-dsa-87 "+material {
		t.Errorf("unexpected canonical: %q", k.Canonical)
	}
}

func TestParseLineIgnoresNonKeyLinesWithUnknownAllowed(t *testing.T) {
	opts := Options{AllowUnknownTypes: true}
	lines := []string{
		"",
		"# a comment",
		"not a key at all, just prose",
		"justonefield",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"someoption=1 anotheroption=2",
	}
	for _, l := range lines {
		k, err := ParseLineWithOptions(l, opts)
		if err != nil {
			continue
		}
		if k != nil {
			t.Errorf("line %q should not parse as a key, got %+v", l, k)
		}
	}
}

func TestParseLineUnknownTypeRequiresWellFormedBlob(t *testing.T) {
	opts := Options{AllowUnknownTypes: true}

	// Valid base64 but the wire blob does not declare the claimed algorithm.
	mismatch := "ml-dsa-65 " + encodeBlob("ssh-ed25519", bytes.Repeat([]byte{0x03}, 32))
	if _, err := ParseLineWithOptions(mismatch, opts); err == nil {
		t.Error("blob whose embedded algorithm disagrees with the line should be rejected")
	}

	// Garbage that is not length-prefixed at all.
	if _, err := ParseLineWithOptions("ml-dsa-65 "+strings.Repeat("QUJD", 12), opts); err == nil {
		t.Error("malformed key material should be rejected")
	}
}

func TestParseWithOptionsDeduplicatesAcrossKnownAndUnknown(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	known := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	unknown := "ml-dsa-44 " + encodeBlob("ml-dsa-44", bytes.Repeat([]byte{0x04}, 40))

	text := known + "\n" + unknown + "\n" + known + "\n"

	got, err := ParseWithOptions(text, Options{AllowUnknownTypes: true})
	if err != nil {
		t.Fatalf("ParseWithOptions: %v", err)
	}
	unique := Deduplicate(got)
	if len(unique) != 2 {
		t.Fatalf("expected 2 unique keys, got %d", len(unique))
	}
}
