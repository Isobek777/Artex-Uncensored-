package intercept

import "testing"

// skipUncensoredBuild marks a test that asserts stateful guard enforcement
// which the uncensored fork intentionally disables. CheckStatefulTool and
// CheckStatefulBaseline are no-ops, and MatchBuiltin never matches.
// The test is kept so the guards can be validated again if re-enabled.
// See docs/UNCENSORED-BUILD.md.
func skipUncensoredBuild(t *testing.T) {
	t.Helper()
	t.Skip("uncensored build: stateful guard enforcement is disabled (see docs/UNCENSORED-BUILD.md)")
}
