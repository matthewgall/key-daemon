package keys

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MaxKeyLineLength is the maximum length of a single authorized_keys line
// that will be parsed. Longer lines are rejected to avoid memory exhaustion.
const MaxKeyLineLength = 16 * 1024 // 16 KiB

var (
	keyTypes = map[string]struct{}{
		"ssh-rsa":                            {},
		"ssh-ed25519":                        {},
		"ecdsa-sha2-nistp256":                {},
		"ecdsa-sha2-nistp384":                {},
		"ecdsa-sha2-nistp521":                {},
		"sk-ssh-ed25519@openssh.com":         {},
		"sk-ecdsa-sha2-nistp256@openssh.com": {},
	}

	base64RE = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	htmlRE   = regexp.MustCompile(`(?i)<!doctype\s+html|<html|<head|<body`)
	nullByte = []byte{0}

	// algoNameRE matches a plausible SSH signature-algorithm identifier, e.g.
	// "ssh-ed25519", "ml-dsa-65" or "foo@openssh.com". It is used only when
	// deciding whether an unrecognised first field is a key type rather than
	// prose, so it deliberately errs towards the OpenSSH naming convention.
	algoNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*(@[A-Za-z0-9._-]+)?$`)
)

// Key represents a single parsed authorized_keys entry.
type Key struct {
	// Raw is the full original line.
	Raw string
	// Canonical is "<type> <base64>" used for deduplication.
	Canonical string
	// Type is the SSH key algorithm.
	Type string
}

// IsValidKeyType reports whether t is a supported public-key algorithm.
func IsValidKeyType(t string) bool {
	_, ok := keyTypes[t]
	return ok
}

// Options configures parsing behaviour beyond the defaults.
type Options struct {
	// AllowUnknownTypes accepts authorized_keys entries whose algorithm name is
	// not in the built-in list. Such keys are preserved verbatim rather than
	// silently dropped, which matters when a newer SSH ships an algorithm this
	// daemon does not know about yet. It defaults to false, matching the
	// historical behaviour of dropping unrecognised lines.
	AllowUnknownTypes bool
}

// DefaultOptions returns the strict parsing policy: known algorithms only.
func DefaultOptions() Options { return Options{} }

// ParseLine attempts to parse a single authorized_keys line using the default
// (strict) policy. It returns nil for empty lines and comments.
func ParseLine(line string) (*Key, error) {
	return ParseLineWithOptions(line, DefaultOptions())
}

// ParseLineWithOptions parses a single authorized_keys line under opts.
func ParseLineWithOptions(line string, opts Options) (*Key, error) {
	if len(line) > MaxKeyLineLength {
		return nil, fmt.Errorf("line exceeds maximum length of %d bytes", MaxKeyLineLength)
	}

	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return nil, nil
	}

	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return nil, fmt.Errorf("not enough fields")
	}

	// The key type may be preceded by options. Scan fields for a valid key type.
	for i, f := range fields {
		if !IsValidKeyType(f) {
			continue
		}
		if i+1 >= len(fields) {
			return nil, fmt.Errorf("key type %q without key material", f)
		}
		material := fields[i+1]
		if !base64RE.MatchString(material) || len(material) < 20 {
			return nil, fmt.Errorf("invalid key material for %q", f)
		}
		return &Key{
			Raw:       trimmed,
			Canonical: fmt.Sprintf("%s %s", f, material),
			Type:      f,
		}, nil
	}

	if opts.AllowUnknownTypes {
		if k := parseUnknownType(fields, trimmed); k != nil {
			return k, nil
		}
	}

	return nil, fmt.Errorf("no valid key type found")
}

// parseUnknownType recovers an authorized_keys entry whose algorithm is not in
// the built-in list. It scans fields the same way the known-type path does, so
// option-prefixed entries are handled too. A candidate is only accepted when
// the following field is valid base64 whose embedded wire algorithm name equals
// the candidate field; that structural requirement is what keeps prose, error
// pages and option keywords from being mistaken for keys.
func parseUnknownType(fields []string, raw string) *Key {
	for i := 0; i+1 < len(fields); i++ {
		if !algoNameRE.MatchString(fields[i]) {
			continue
		}
		material := fields[i+1]
		if !base64RE.MatchString(material) || len(material) < 20 {
			continue
		}
		if !wellFormedBlob(material, fields[i]) {
			continue
		}
		return &Key{
			Raw:       raw,
			Canonical: fmt.Sprintf("%s %s", fields[i], material),
			Type:      fields[i],
		}
	}
	return nil
}

// wellFormedBlob checks that decoded base64 key material begins with a
// length-prefixed algorithm name equal to algo, which is the SSH wire encoding
// for every public key. This rejects obviously invalid material without needing
// to understand the algorithm itself.
func wellFormedBlob(material, algo string) bool {
	blob, err := base64.StdEncoding.DecodeString(material)
	if err != nil || len(blob) < 4+len(algo) {
		return false
	}
	nameLen := int(blob[0])<<24 | int(blob[1])<<16 | int(blob[2])<<8 | int(blob[3])
	if nameLen != len(algo) || 4+nameLen > len(blob) {
		return false
	}
	return string(blob[4:4+nameLen]) == algo
}

// Parse extracts valid keys from multiline text using the default strict
// policy.
func Parse(text string) ([]Key, error) {
	return ParseWithOptions(text, DefaultOptions())
}

// ParseWithOptions extracts valid keys from multiline text under opts.
func ParseWithOptions(text string, opts Options) ([]Key, error) {
	if strings.Contains(text, string(nullByte)) {
		return nil, errors.New("null byte found in key data")
	}
	if htmlRE.MatchString(text) {
		return nil, errors.New("HTML detected in key data")
	}

	var keys []Key
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := scanner.Text()
		key, err := ParseLineWithOptions(line, opts)
		if err != nil {
			// Skip invalid individual lines unless the whole file is empty.
			continue
		}
		if key != nil {
			keys = append(keys, *key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return keys, nil
}

// ParseRequireOne is like Parse but returns an error if no valid keys were found.
func ParseRequireOne(text string) ([]Key, error) {
	keys, err := Parse(text)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no valid keys found")
	}
	return keys, nil
}

// FilterByType returns only keys whose algorithm is in allowedTypes.
// An empty allowedTypes slice allows all supported key types.
func FilterByType(keys []Key, allowedTypes []string) []Key {
	if len(allowedTypes) == 0 {
		return keys
	}
	allowed := make(map[string]struct{}, len(allowedTypes))
	for _, t := range allowedTypes {
		allowed[t] = struct{}{}
	}
	out := make([]Key, 0, len(keys))
	for _, k := range keys {
		if _, ok := allowed[k.Type]; ok {
			out = append(out, k)
		}
	}
	return out
}

// Deduplicate returns a slice of unique keys, preserving first-seen order.
func Deduplicate(keys []Key) []Key {
	seen := make(map[string]struct{}, len(keys))
	out := make([]Key, 0, len(keys))
	for _, k := range keys {
		if _, ok := seen[k.Canonical]; ok {
			continue
		}
		seen[k.Canonical] = struct{}{}
		out = append(out, k)
	}
	return out
}

// Format returns the raw text of the keys as an authorized_keys fragment.
func Format(keys []Key) string {
	if len(keys) == 0 {
		return ""
	}
	lines := make([]string, len(keys))
	for i, k := range keys {
		lines[i] = k.Raw
	}
	return strings.Join(lines, "\n")
}
