package validation

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsValidEpochDates(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		//valid epoch test cases
		{"valid december", "2026-12", true},
		{"valid september", "2026-09", true},
		// invalid epoch test cases (invalid month, invalid format)
		{"invalid month", "2026-13", false},
		{"invalid zero month", "2026-00", false},
		{"invalid single digit month", "2026-1", false},
		{"invalid three digit month", "2026-123", false},
		{"invalid alphanumeric month", "2026-1a", false},
		{"invalid zero year and month", "0000-00", false},
		// incorrect format test cases (doesn't follow YYYY-MM)
		{"invalid slash format", "2026/12", false},
		{"invalid period format", "2026.12", false},
		{"invalid underscore format", "2026_12", false},
		{"invalid space format", "2026 12", false},
		{"invalid concatenated format", "202612", false},
		{"invalid hyphen format", "2026-1-", false},
		{"invalid trailing hyphen", "2026-12-", false},
		// edge cases
		{"invalid zero month", "2026-00", false},
		{"invalid month", "2026-13", false},
		{"Empty string", "", false},
		{"Non-numeric year", "abcd-12", false},
		{"Leading whitespace", " 2026-12", false},
		{"Trailing whitespace", "2026-12 ", false},
		{"Full date (YYYY-MM-DD)", "2026-12-01", false},
		{"Year length too short", "26-12", false},
		{"Year length too long", "20260-12", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Epoch(tt.input))
		})
	}
}
