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

	// optionNameRE matches an authorized_keys option name such as "from",
	// "no-pty" or "no-X11-forwarding".
	optionNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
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
	// KeyOptions constrains the option prefix that may precede a key. The zero
	// value applies DefaultAllowedOptions, which permits restrictive options and
	// denies ones that grant capability, such as command=.
	KeyOptions OptionPolicy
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

	fields, err := splitTopFields(trimmed)
	if err != nil {
		return nil, err
	}
	if len(fields) < 2 {
		return nil, fmt.Errorf("not enough fields")
	}

	// Locate the algorithm token. Fields before it are an option prefix; fields
	// after the key material are the comment.
	idx := -1
	for i := 0; i+1 < len(fields); i++ {
		material := fields[i+1]
		if !base64RE.MatchString(material) || len(material) < 20 {
			continue
		}
		switch {
		case IsValidKeyType(fields[i]):
			idx = i
		case opts.AllowUnknownTypes && wellFormedBlob(material, fields[i]) && algoNameRE.MatchString(fields[i]):
			idx = i
		}
		if idx >= 0 {
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("no valid key type found")
	}

	if err := opts.KeyOptions.CheckOptions(strings.Join(fields[:idx], " ")); err != nil {
		return nil, err
	}

	keyType, material := fields[idx], fields[idx+1]

	return &Key{
		Raw:       trimmed,
		Canonical: fmt.Sprintf("%s %s", keyType, material),
		Type:      keyType,
	}, nil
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
