package sqltrace

import "testing"

// Credentials must never reach an event or a raw-evidence rendering. The
// synthetic values below are fictional and deliberately marked as such.
func TestRedactRemovesPasswordValues(t *testing.T) {
	cases := []struct{ in, want string }{
		{
			`ALTER LOGIN [test_login] WITH PASSWORD=N'SYNTHETIC-NOT-A-SECRET', DEFAULT_DATABASE=[TESTDB]`,
			`ALTER LOGIN [test_login] WITH PASSWORD=***REDACTED***, DEFAULT_DATABASE=[TESTDB]`,
		},
		{
			`ALTER LOGIN [test_login] WITH PASSWORD = 'SYNTHETIC-NOT-A-SECRET'`,
			`ALTER LOGIN [test_login] WITH PASSWORD = ***REDACTED***`,
		},
		{
			"ALTER LOGIN [t] WITH PASSWORD=N'\n******', CHECK_POLICY=ON",
			`ALTER LOGIN [t] WITH PASSWORD=***REDACTED***, CHECK_POLICY=ON`,
		},
		{
			`conn pwd=SYNTHETIC-VALUE;database=TESTDB`,
			`conn pwd=***REDACTED***;database=TESTDB`,
		},
		{
			`secret=SYNTHETIC-VALUE token=SYNTHETIC-VALUE2`,
			`secret=***REDACTED*** token=***REDACTED***`,
		},
		{
			`Login failed for user 'test_login'. Reason: Password did not match.`,
			`Login failed for user 'test_login'. Reason: Password did not match.`,
		},
	}
	for _, c := range cases {
		if got := Redact(c.in); got != c.want {
			t.Fatalf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
