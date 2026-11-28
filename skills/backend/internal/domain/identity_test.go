package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeUsername(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected Username
		wantErr  bool
	}{
		{name: "normalizes case and surrounding spaces", input: "  Alice-7  ", expected: Username("alice-7")},
		{name: "rejects short value", input: "ab", wantErr: true},
		{name: "rejects non-ASCII value", input: "álîce", wantErr: true},
		{name: "rejects unsupported punctuation", input: "alice/name", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := NormalizeUsername(test.input)
				if test.wantErr {
					if !errors.Is(err, ErrInvalidUsername) {
						t.Fatalf("NormalizeUsername(%q) error = %v, want ErrInvalidUsername", test.input, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("NormalizeUsername(%q): %v", test.input, err)
				}
				if got != test.expected {
					t.Fatalf("NormalizeUsername(%q) = %q, want %q", test.input, got, test.expected)
				}
		})
	}
}

func TestValidatePasswordBounds(t *testing.T) {
	if err := ValidatePassword("correct horse battery staple"); err != nil {
		t.Fatalf("ValidatePassword(valid passphrase): %v", err)
	}
	if err := ValidatePassword("abcdefghijkl"); err != nil {
		t.Fatalf("ValidatePassword(minimum length): %v", err)
	}
	for _, password := range []string{"short", strings.Repeat("x", 129), strings.Repeat(" ", 12), string([]byte{0xff})} {
		if err := ValidatePassword(password); !errors.Is(err, ErrInvalidPassword) {
			t.Errorf("ValidatePassword(%q) error = %v, want ErrInvalidPassword", password, err)
		}
	}
}
