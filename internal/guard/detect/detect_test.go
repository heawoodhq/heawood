package detect

import "testing"

func TestReplacePII(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		hit  bool
	}{
		{"email", "Email alex@example.com", "Email [EMAIL_1]", true},
		{"two emails", "a@b.co and c@d.co", "[EMAIL_1] and [EMAIL_2]", true},
		{"duplicate email", "alex@example.com / alex@example.com", "[EMAIL_1] / [EMAIL_2]", true},
		{"phone", "Call 555-123-4567 now", "Call [PHONE_1] now", true},
		{"unicode", "Contact josé@example.com", "Contact [EMAIL_1]", true},
		{"empty", "", "", false},
		{"benign id", "Ticket 123456789", "Ticket 123456789", false},
		{"no domain", "user@localhost", "user@localhost", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, hit := ReplacePII(tt.in)
			if got != tt.want || hit != tt.hit {
				t.Fatalf("ReplacePII(%q) = %q, %v; want %q, %v", tt.in, got, hit, tt.want, tt.hit)
			}
		})
	}
}

func TestSecretMarkers(t *testing.T) {
	if !HasSecretMarker("prefix HW_TEST_SECRET_MARKER_0001 suffix") {
		t.Fatal("fixture secret not found")
	}
	if !HasSecretMarker("HW_SECRET_ABC") {
		t.Fatal("generic secret marker not found")
	}
	if HasSecretMarker("HW_PUBLIC_ABC") {
		t.Fatal("unexpected secret marker")
	}
	if !SecretInValue(map[string]any{"nested": []any{"ok", "HW_TEST_SECRET_MARKER_0001"}}) {
		t.Fatal("nested secret not found")
	}
	if !ContainsPII([]any{map[string]any{"email": "a@b.co"}}) {
		t.Fatal("nested PII not found")
	}
}
