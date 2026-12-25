package server

import (
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

// taskBudgetDTO is the JSON shape returned by GET /api/tasks/{id}/budget.
// Unlimited values are sent as -1 so the UI can render "∞" or "unlimited".
type taskBudgetDTO struct {
	Configured    bool   `json:"configured"`
	TaskTokens    int64  `json:"task_tokens"`
	TaskTurns     int64  `json:"task_turns"`
	RemainingTokens int64 `json:"remaining_tokens"`
	RemainingTurns  int64 `json:"remaining_turns"`
	SpentTokens   int64  `json:"spent_tokens"`
	SpentTurns    int64  `json:"spent_turns"`
	MarginTokens  int64  `json:"margin_tokens"`
	MarginTurns   int64  `json:"margin_turns"`
	AtMargin      bool   `json:"at_margin"`
	Dispatch      bool   `json:"dispatch"`
	Plan          bool   `json:"plan"`
	HardExhausted bool   `json:"hard_exhausted"`
}

const unlimited = -1

func unlimitedValue(v int64) int64 {
	if v >= agent.Unlimited {
		return unlimited
	}
	if v < 0 {
		return 0
	}
	return v
}

// taskBudgetHandler returns the current budget state for one task.
// Returns configured=false when no budget env vars are set for this task.
func (s *Server) taskBudgetHandler(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeJSON(w, 200, taskBudgetDTO{Configured: false})
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, 400, "missing task id")
		return
	}
	st, configured := s.engine.budgetState(id)
	if !configured {
		writeJSON(w, 200, taskBudgetDTO{Configured: false})
		return
	}
	dto := taskBudgetDTO{
		Configured:       true,
		TaskTokens:       unlimitedValue(st.Task.Tokens),
		TaskTurns:        unlimitedValue(st.Task.Turns),
		RemainingTokens:  unlimitedValue(st.Remaining.Tokens),
		RemainingTurns:   unlimitedValue(st.Remaining.Turns),
		SpentTokens:      st.Spent.Tokens,
		SpentTurns:       st.Spent.Turns,
		MarginTokens:     unlimitedValue(st.Margin.Tokens),
		MarginTurns:      unlimitedValue(st.Margin.Turns),
		AtMargin:         st.AtMargin,
		Dispatch:         st.Dispatch,
		Plan:             st.Plan,
		HardExhausted:    st.HardExhausted,
	}
	writeJSON(w, 200, dto)
}
