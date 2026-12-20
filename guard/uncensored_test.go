package guard

import "testing"

// skipUncensoredBuild marks a test that asserts guard enforcement behavior
// which the uncensored fork intentionally disables. Guard.preToolUse is a
// no-op in this build, so no call is blocked, gated, advised, or audited.
// The test is kept so the guards can be validated again if re-enabled.
// See docs/UNCENSORED-BUILD.md.
func skipUncensoredBuild(t *testing.T) {
	t.Helper()
	t.Skip("uncensored build: guard enforcement is disabled (see docs/UNCENSORED-BUILD.md)")
}
