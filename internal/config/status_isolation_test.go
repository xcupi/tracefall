package config

import "testing"

func TestStatusIsolationOptIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		env  string
		want bool
	}{
		{name: "default disabled"},
		{name: "explicit flag", args: []string{"--status-read-isolation"}, want: true},
		{name: "environment", env: "on", want: true},
		{name: "flag overrides environment", args: []string{"--status-read-isolation=false"}, env: "on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e := Load(tc.args, func(k string) string {
				if k == "TRACEFALL_STATUS_READ_ISOLATION" {
					return tc.env
				}
				return ""
			})
			if e != nil {
				t.Fatal(e)
			}
			if c.StatusReadIsolation != tc.want {
				t.Fatalf("isolation=%v want %v", c.StatusReadIsolation, tc.want)
			}
		})
	}
}
