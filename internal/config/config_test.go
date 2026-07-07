package config

import "testing"

// TestMaxConnsPerIPDefault checks the resolve() semantics: unset (0) hardens to the
// default, a negative value is the explicit disable, and a positive value is kept
// (clamped to the ceiling).
func TestMaxConnsPerIPDefault(t *testing.T) {
	cases := []struct {
		name string
		in   int
		want int
	}{
		{"unset applies the default", 0, defaultMaxConnsPerIP},
		{"negative disables (mapped to 0)", -1, 0},
		{"positive is kept", 8, 8},
		{"positive is clamped", 1_000_000, 100000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{MaxConnsPerIP: tc.in}
			if err := c.resolve(); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if c.MaxConnsPerIP != tc.want {
				t.Errorf("MaxConnsPerIP = %d, want %d", c.MaxConnsPerIP, tc.want)
			}
		})
	}
}
