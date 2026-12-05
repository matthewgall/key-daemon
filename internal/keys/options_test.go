package keys

import (
	"strings"
	"testing"
)

const testMaterial = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDExampleKeyMaterialHere1234567890abcdefgh"

func TestCheckOptionsDeniesCapabilityGranting(t *testing.T) {
	cases := map[string]string{
		`command="rm -rf /"`:          "command",
		`environment="LD_PRELOAD=/x"`: "environment",
		`user-rc="/tmp/evil.sh"`:      "user-rc",
		`cert-authority`:              "cert-authority",
		`tunnel="0"`:                  "tunnel",
		`permitopen="localhost:80"`:   "permitopen",
		`permitlisten="8080"`:         "permitlisten",
	}
	for prefix, want := range cases {
		if err := (OptionPolicy{}).CheckOptions(prefix); err == nil {
			t.Errorf("%s: expected rejection", prefix)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %q should name %q", prefix, err, want)
		}
	}
}

func TestCheckOptionsAllowsRestrictive(t *testing.T) {
	for _, prefix := range []string{
		`from="1.2.3.4"`,
		`from="*.example.com",from="10.0.0.0/8"`,
		`restrict`,
		`no-pty`,
		`no-agent-forwarding,no-X11-forwarding,no-port-forwarding`,
		`principals="alice,bob"`,
		`expiry-time="20300101"`,
		`no-touch-required`,
		``,
	} {
		if err := (OptionPolicy{}).CheckOptions(prefix); err != nil {
			t.Errorf("%q: unexpected rejection: %v", prefix, err)
		}
	}
}

// TestParseLineRejectsCommaHiddenOption covers the bypass where a dangerous
// option hides after a comma inside a single whitespace-delimited field.
func TestParseLineRejectsCommaHiddenOption(t *testing.T) {
	line := `from="1.2.3.4",command="id" ssh-rsa ` + testMaterial
	_, err := ParseLine(line)
	if err == nil {
		t.Fatal("expected rejection of command= hidden behind a comma")
	}
	if !strings.Contains(err.Error(), "command") {
		t.Errorf("error should name command: %v", err)
	}
}

// TestParseLineQuoteAwareTokenizing covers the bypass where an option value
// contains something that looks like an algorithm name.
func TestParseLineQuoteAwareTokenizing(t *testing.T) {
	line := `command="echo ssh-rsa AAAA" ssh-rsa ` + testMaterial
	if _, err := ParseLine(line); err == nil {
		t.Fatal("expected rejection when command= wraps a lookalike token")
	}

	// A restrictive option whose quoted value contains a space must still parse,
	// proving the tokenizer does not split inside quotes.
	ok := `from="a b" ssh-rsa ` + testMaterial
	k, err := ParseLine(ok)
	if err != nil {
		t.Fatalf("quoted option value with a space should parse: %v", err)
	}
	if !strings.HasPrefix(k.Raw, `from="a b"`) {
		t.Errorf("prefix lost: %q", k.Raw)
	}
}

func TestParseLineUnterminatedQuote(t *testing.T) {
	line := `from="1.2.3.4 ssh-rsa ` + testMaterial
	if _, err := ParseLine(line); err == nil {
		t.Error("expected error for unterminated quote")
	}
}

func TestOptionPolicyOverride(t *testing.T) {
	line := `command="git-upload-pack '/srv/x.git'" ssh-rsa ` + testMaterial

	if _, err := ParseLine(line); err == nil {
		t.Fatal("command= must be denied by default")
	}

	p := OptionPolicy{Allowed: append([]string{"command"}, DefaultAllowedOptions...)}
	k, err := ParseLineWithOptions(line, Options{KeyOptions: p})
	if err != nil {
		t.Fatalf("explicit override should accept: %v", err)
	}
	if k.Type != "ssh-rsa" {
		t.Errorf("type = %q", k.Type)
	}

	// Overriding one option must not implicitly permit the others.
	if _, err := ParseLineWithOptions(`environment="X=1" ssh-rsa `+testMaterial, Options{KeyOptions: p}); err == nil {
		t.Error("override of command must not allow environment")
	}
}

func TestOptionPolicyValidate(t *testing.T) {
	if err := (OptionPolicy{Allowed: []string{"command"}}).Validate(); err != nil {
		t.Errorf("valid name rejected: %v", err)
	}
	if err := (OptionPolicy{Allowed: []string{"not a name"}}).Validate(); err == nil {
		t.Error("expected error for invalid option name")
	}
	if err := (OptionPolicy{Allowed: []string{"  "}}).Validate(); err == nil {
		t.Error("expected error for blank option name")
	}
}

func TestParseLineMalformedOptionPrefix(t *testing.T) {
	for _, line := range []string{
		`ssh-rsa=` + testMaterial,
		`="x" ssh-rsa ` + testMaterial,
		`from= ssh-rsa ` + testMaterial,
		`, ssh-rsa ` + testMaterial,
	} {
		if _, err := ParseLine(line); err == nil {
			t.Errorf("expected rejection of malformed prefix: %q", line)
		}
	}
}
