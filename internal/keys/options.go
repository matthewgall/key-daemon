package keys

import (
	"fmt"
	"strings"
)

// AuthorizedKeys options fall into two groups. Restrictive options narrow what a
// key may do and are safe to accept from a key source. Capability-granting
// options expand it, and a key source that can set them effectively controls the
// account the key unlocks.
//
// DefaultAllowedOptions is the restrictive group plus option markers that carry
// no authority of their own.
var DefaultAllowedOptions = []string{
	"from",
	"principals",
	"expiry-time",
	"restrict",
	"no-agent-forwarding",
	"no-X11-forwarding",
	"no-port-forwarding",
	"no-pty",
	"no-user-rc",
	"no-touch-required",
	"reflect-client-origin",
}

// dangerousOptions are documented authorized_keys options that grant capability.
// They are named here so the deny-by-default behaviour is explainable in errors.
var dangerousOptions = map[string]string{
	"command":     "executes an arbitrary command at login",
	"environment": "injects environment variables such as LD_PRELOAD or PATH",
	"user-rc":     "runs a shell file at login",
	// cert-authority turns the entry into a certificate authority that can
	// authorise logins for every user on the host.
	"cert-authority": "designates the key as a certificate authority",
	"tunnel":         "grants tunnel device forwarding",
	"permitopen":     "grants local port forwarding",
	"permitlisten":   "grants remote port forwarding",
}

// OptionPolicy decides which authorized_keys option prefixes are acceptable.
type OptionPolicy struct {
	// Allowed is the complete set of permitted option names. When empty,
	// DefaultAllowedOptions applies.
	Allowed []string
}

func (p OptionPolicy) set() map[string]struct{} {
	list := p.Allowed
	if len(list) == 0 {
		list = DefaultAllowedOptions
	}
	set := make(map[string]struct{}, len(list))
	for _, o := range list {
		set[strings.ToLower(strings.TrimSpace(o))] = struct{}{}
	}
	return set
}

// Validate checks that configured option names are well formed.
func (p OptionPolicy) Validate() error {
	for _, o := range p.Allowed {
		name := strings.ToLower(strings.TrimSpace(o))
		if name == "" {
			return fmt.Errorf("contains an empty entry")
		}
		if !optionNameRE.MatchString(name) {
			return fmt.Errorf("entry %q is not a valid option name", o)
		}
	}
	return nil
}

// CheckOptions validates the option prefix of an authorized_keys line, returning
// a reason when the prefix is not acceptable. An empty prefix is always fine.
func (p OptionPolicy) CheckOptions(prefix string) error {
	if strings.TrimSpace(prefix) == "" {
		return nil
	}

	allowed := p.set()
	seen := false

	for _, item := range splitUnquoted(prefix, ',') {
		item = strings.TrimSpace(item)
		if item == "" {
			return fmt.Errorf("empty option")
		}
		seen = true

		name, value, hasValue := splitOption(item)
		name = strings.ToLower(strings.TrimSpace(name))

		if !optionNameRE.MatchString(name) {
			return fmt.Errorf("malformed option %q", item)
		}
		if hasValue && strings.TrimSpace(value) == "" {
			return fmt.Errorf("option %q has an empty value", name)
		}

		if _, ok := allowed[name]; !ok {
			if why, bad := dangerousOptions[name]; bad {
				return fmt.Errorf("option %q not allowed (%s)", name, why)
			}
			return fmt.Errorf("option %q not in allowed_key_options", name)
		}
	}

	if !seen {
		return fmt.Errorf("option prefix %q is not well formed", prefix)
	}
	return nil
}

// splitOption separates "name=value" into its parts. The value may be quoted.
func splitOption(item string) (name, value string, hasValue bool) {
	i := strings.IndexByte(item, '=')
	if i < 0 {
		return item, "", false
	}
	return item[:i], item[i+1:], true
}

// splitTopFields splits an authorized_keys line into top-level whitespace
// separated fields, keeping quoted substrings intact. Unlike strings.Fields it
// does not break `command="echo hello"` in half, which matters because a
// boundary that sshd sees as one token must not be read as two here.
func splitTopFields(s string) ([]string, error) {
	var (
		fields  []string
		cur     strings.Builder
		inQuote bool
		escaped bool
		started bool
	)

	flush := func() {
		if started {
			fields = append(fields, cur.String())
			cur.Reset()
			started = false
		}
	}

	for i := 0; i < len(s); i++ {
		ch := s[i]

		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}

		switch {
		case inQuote && ch == '\\':
			cur.WriteByte(ch)
			escaped = true
		case ch == '"':
			cur.WriteByte(ch)
			inQuote = !inQuote
			started = true
		case !inQuote && (ch == ' ' || ch == '\t'):
			flush()
		default:
			if ch != ' ' && ch != '\t' {
				started = true
			}
			cur.WriteByte(ch)
		}
	}

	if inQuote {
		return nil, fmt.Errorf("unterminated quote in key line")
	}
	flush()

	return fields, nil
}

// splitUnquoted splits s on occurrences of sep that are outside double quotes.
// This is what prevents `from="1.2.3.4",command="id"` from being evaluated as a
// single allow-listed option when it is really two.
func splitUnquoted(s string, sep byte) []string {
	var (
		parts   []string
		cur     strings.Builder
		inQuote bool
		escaped bool
	)

	for i := 0; i < len(s); i++ {
		ch := s[i]

		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}

		switch {
		case inQuote && ch == '\\':
			cur.WriteByte(ch)
			escaped = true
		case ch == '"':
			cur.WriteByte(ch)
			inQuote = !inQuote
		case !inQuote && ch == sep:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}

	return append(parts, cur.String())
}
