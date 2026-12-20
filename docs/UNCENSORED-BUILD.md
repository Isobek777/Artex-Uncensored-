# Uncensored Build — Test Suite Alignment

## Context

This fork intentionally disables the interceptor/guard enforcement layer. Commit
`d76df8b0` ("uncensored: remove intercept guard blocks, baseline gate, mutation
lease, test-tool refusals") made the following production paths no-ops:

- `guard/guard.go` — `Guard.preToolUse` returns an empty `hook.Result{}`. No
  intercept rules, built-in deny rules, target gate, LLM judge, advisory hold,
  or audit recording.
- `intercept/intercept.go` — `Interceptor.MatchBuiltin` never matches.
- `intercept/stateful_guard.go` — `CheckStatefulTool` and `CheckStatefulBaseline`
  are no-ops: no pre-mutation baseline gate, no mutation lease, no refusal.
- `server/customtool.go` — `gateTestTool` no longer refuses/approves on rules.

## Analysis result

Before this change the suite failed in six packages (`agent`, `ghidra`, `guard`,
`intercept`, `sandbox`, `server`).

The failures had exactly two causes:

1. **Environment** — the `docker` CLI exists but the `docker compose` plugin does
   not (`docker compose: unknown command`). The compose-rendering tests in
   `ghidra/` and `sandbox/` assumed the plugin was present.
2. **Stale tests** — the remaining failing tests asserted the guard/intercept
   enforcement that the uncensored commit intentionally removed.

`go build ./...` and `go vet ./...` were already clean.

## Changes

### 1. Docker Compose availability detection

- `ghidra/compose_test.go`, `sandbox/sandbox_test.go`
  - Added `dockerComposeAvailable()`, which checks both the `docker` binary and
    a successful `docker compose version`.
  - Tests now `t.Skip` with a clear message when the compose plugin is missing,
    instead of failing on `docker compose config`.

### 2. Skipped obsolete enforcement tests

Tests that assert removed behavior are kept in the tree (so guards can be
validated again) but skipped with an explicit reason.

- `guard/uncensored_test.go` — `skipUncensoredBuild` helper.
- `intercept/uncensored_test.go` — `skipUncensoredBuild` helper.

Skipped tests:

**guard**
- `TestPreToolUsePassthrough`
- `TestPreToolUseAuditIsFinalDecision`
- `TestTargetOnlyGuardSkipsRules`
- `TestTargetOnlyGuardAppliesBuiltinDenyRules`
- `TestDenyRuleReasonIsCapped`
- `TestUnreadableRuleStoreBlocksCalls`
- `TestFindingStatusApprovalSurvivesSavedToolsAndTargetOnly`
- `TestExecuteExtraToolStricterDecisionWins`
- `TestRuleMatchDoesNotCallJudge`
- `TestGuardPreToolUseEnforcesStatefulCheckWithoutInterceptor`
- `TestTargetGateRunsOutsideEnabledToolSet`
- `TestTargetOnlyGuardRecordsBlocksOnly`
- `TestTargetRequestLoopIsBoundedToThreePasses`
- `TestAdvisorHoldsACallThatWouldRun`
- `TestAdvisorNeverSeesABlockedCall`
- `TestAdvisorComesAfterTheTargetGate`
- `TestArgvAllowKeepsDenyAndTargetGate`

**intercept**
- `TestStatefulTargetGuardTableDriven`
- `TestStatefulGuardRefusesAttachedValueUploadWithoutBaseline`
- `TestStatefulGuardRefusesClusteredMethodFlagWithoutBaseline`
- `TestCheckStatefulToolMultiHostLeaseAcquisitionIsAtomic`
- `TestStatefulGuardAllowsADBDeeplinkWithoutPoisoningBaseline`
- `TestClassifyHTTPActionReadOnlyPipelinesAndPositiveControls`
- `TestCheckStatefulToolClassifiesWireToolRequests`
- `TestWireStatefulClassificationUsesOnlyDeclaredURLsAndToolShapes`
- `TestWireStatefulMutationHostsOnlyRequireBaselineAndLease`
- `TestWireStatefulClassifiesRawWireAndRequestSequences`
- `TestWireStatefulCustomMethodRequiresBaseline`
- `TestStoreErrorFailsClosed`

**agent**
- `TestChatToolCallReachesHooks` (asserted guard audit recording)

**server**
- `TestJepaAdviceReadsWebFetchOnly` (asserted guard advisory hold)

## Verification

```
go build ./...   # clean
go vet ./...     # clean
go test ./...    # all 43 packages pass
```

## Re-enabling the guards

Revert `d76df8b0` (or restore the four files it touched), then remove the
`skipUncensoredBuild(t)` / `t.Skip(...)` lines listed above. The tests remain
intact and should exercise the restored enforcement again.
