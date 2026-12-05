package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// MaxKeyBits is an upper bound on configurable key-size limits.
const MaxKeyBits = 16384

// StrengthLimits describes minimum accepted key sizes. A zero value disables
// the corresponding check, so the zero Limits accepts every key.
//
// Sizes are bits of public-key material: the RSA modulus length, and the curve
// field size for elliptic-curve keys. Ed25519 and NIST P-256 both measure 256,
// which is roughly 128-bit classical security.
type StrengthLimits struct {
	// RSAMinBits rejects ssh-rsa keys with a smaller modulus.
	RSAMinBits int `yaml:"rsa_min_bits"`
	// ECMinBits rejects elliptic-curve keys (ECDSA and Ed25519) with a smaller
	// field size.
	ECMinBits int `yaml:"ec_min_bits"`
}

// Active reports whether any limit is enforced.
func (l StrengthLimits) Active() bool {
	return l.RSAMinBits > 0 || l.ECMinBits > 0
}

// Validate checks that the limits are plausible.
func (l StrengthLimits) Validate() error {
	if l.RSAMinBits < 0 || l.ECMinBits < 0 {
		return fmt.Errorf("key strength limits must not be negative")
	}
	if l.RSAMinBits > MaxKeyBits {
		return fmt.Errorf("rsa_min_bits must be at most %d", MaxKeyBits)
	}
	if l.ECMinBits > MaxKeyBits {
		return fmt.Errorf("ec_min_bits must be at most %d", MaxKeyBits)
	}
	return nil
}

// KeyBits returns the security-relevant size of a parsed key in bits. For RSA
// this is the modulus length; for elliptic-curve keys it is the curve field
// size. It returns an error when the key material cannot be decoded or its size
// cannot be determined.
func KeyBits(k Key) (int, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Canonical))
	if err != nil {
		return 0, fmt.Errorf("decode key material: %w", err)
	}

	// Algorithm names for the supported curves encode the field size, and are
	// checked first so hardware-backed (sk-*) variants resolve correctly too.
	switch k.Type {
	case "ssh-rsa":
		// handled below via cryptographic introspection
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return 256, nil
	case "ecdsa-sha2-nistp384":
		return 384, nil
	case "ecdsa-sha2-nistp521":
		return 521, nil
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return 256, nil
	}

	return bitsFromCryptoKey(pub)
}

func bitsFromCryptoKey(pub ssh.PublicKey) (int, error) {
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return 0, fmt.Errorf("cannot determine key size for %q", pub.Type())
	}
	switch real := cpk.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		if real.N == nil {
			return 0, fmt.Errorf("rsa key has no modulus")
		}
		return real.N.BitLen(), nil
	case *ecdsa.PublicKey:
		if real.Curve == nil {
			return 0, fmt.Errorf("ecdsa key has no curve")
		}
		return real.Curve.Params().BitSize, nil
	case ed25519.PublicKey:
		return 8 * len(real), nil
	default:
		return 0, fmt.Errorf("cannot determine key size for %q", pub.Type())
	}
}

// requiredBits returns the limit that applies to this key's algorithm family.
func (l StrengthLimits) requiredBits(k Key) int {
	if k.Type == "ssh-rsa" {
		return l.RSAMinBits
	}
	return l.ECMinBits
}

// FilterWeak returns the keys that satisfy the strength limits, along with
// human-readable reasons for each rejection. Keys whose size cannot be
// determined are rejected: undecodable material is not a usable authorized_keys
// entry regardless of strength.
func FilterWeak(in []Key, l StrengthLimits) (kept []Key, rejected []string) {
	if !l.Active() {
		return in, nil
	}

	kept = make([]Key, 0, len(in))
	for _, k := range in {
		label := shortFingerprint(k)

		bits, err := KeyBits(k)
		if err != nil {
			rejected = append(rejected, fmt.Sprintf("%s: %v", label, err))
			continue
		}

		if min := l.requiredBits(k); min > 0 && bits < min {
			rejected = append(rejected, fmt.Sprintf("%s is %d bits, minimum is %d", label, bits, min))
			continue
		}

		kept = append(kept, k)
	}
	return kept, rejected
}

// shortFingerprint labels a key for log output without echoing full material.
func shortFingerprint(k Key) string {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Canonical))
	if err != nil {
		return k.Type + " <unparseable>"
	}
	return fmt.Sprintf("%s %s", k.Type, ssh.FingerprintSHA256(pub))
}
