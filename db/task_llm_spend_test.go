package db

import (
	"fmt"
	"testing"
	"time"
)

// Judge calls share the planner or worker sink and count toward the task cap.
// Chat rows for the same task do not, or a restart would tighten the cap.
func TestTaskLLMSpendCountsJudgeNotChat(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := fmt.Sprintf("spend-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
	})
	insert := func(worker string, in, out int) {
		t.Helper()
		if err := d.InsertLLMUsage(&LLMUsage{
			TaskID: taskID, Worker: worker, InputTokens: in, OutputTokens: out, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("judge", 30, 10)
	insert("chat", 1000, 1000)

	tokens, turns, err := d.TaskLLMSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if tokens != 40 || turns != 1 {
		t.Fatalf("tokens=%d turns=%d, want the judge row only (40 tokens, 1 turn)", tokens, turns)
	}
}

// TaskLLMSpendDetail counts every ledger row for the task (including chat and
// failed calls) while TaskLLMSpend keeps counting only planner/worker/judge/
// compactor turns. Estimated EUR cost appears only when a priced profile
// covered at least one call.
func TestTaskLLMSpendDetailMatchesLedger(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	taskID := fmt.Sprintf("spend-detail-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name LIKE 'spend-detail-test%'`)
	})

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, price_input_per_m, price_output_per_m)
VALUES ('spend-detail-test-priced', 'openai', 'gpt-4o', 10, 20)`); err != nil {
		t.Fatalf("insert priced profile: %v", err)
	}

	insert := func(worker, model, profile string, in, out int) {
		t.Helper()
		if err := d.InsertLLMUsage(&LLMUsage{
			TaskID: taskID, Worker: worker, Model: model, ProfileName: profile,
			InputTokens: in, OutputTokens: out, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("planner", "", "spend-detail-test-priced", 100, 50)
	insert("worker", "", "spend-detail-test-priced", 200, 100)
	insert("chat", "", "", 1000, 0)
	insert("judge", "", "", 30, 10)

	detail, err := d.TaskLLMSpendDetail(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.TaskID != taskID || detail.Calls != 4 || detail.Tokens != 1490 || detail.Turns != 3 {
		t.Fatalf("calls=%d tokens=%d turns=%d, want 4/1490/3", detail.Calls, detail.Tokens, detail.Turns)
	}
	if !detail.Priced || detail.CostEUR == nil || *detail.CostEUR <= 0 {
		t.Fatalf("expected a positive priced estimate, got priced=%v cost=%v", detail.Priced, detail.CostEUR)
	}

	chatFound := false
	for _, b := range detail.ByWorker {
		if b.Key == "chat" && b.Calls == 1 && b.Tokens == 1000 && b.CostEUR == nil {
			chatFound = true
		}
	}
	if !chatFound {
		t.Fatalf("unpriced chat row missing from by_worker: %+v", detail.ByWorker)
	}
}
