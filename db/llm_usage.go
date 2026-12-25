package db

import (
	"database/sql"
	"sort"
	"strconv"
	"time"
)

// LLMUsage is one lightweight LLM-call metering row — the always-on usage ledger,
// distinct from llm_records (which stores full request/response bodies and is a
// gated debug feature). One row per completion call, written on both success and
// error, so token accounting is complete even for interrupted/failed runs. Carries
// only the dimensions needed to slice token spend (model / profile / task / agent),
// never any prompt or response content.
type LLMUsage struct {
	TaskID        string `json:"task_id"`        // task registry id (matches llm_records.task_id)
	ExplorationID int64  `json:"exploration_id"` // exploration id parsed from the session (0 = unknown/non-task)
	Worker        string `json:"worker"`         // agent lane: worker / planner / mainagent / goals
	Model         string `json:"model"`
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Status        string `json:"status"` // ok | error
}

// EnsureLLMUsageTable creates the llm_usage metering table if it does not exist,
// by re-running the idempotent migration 0002_llm_usage.sql (see
// EnsureLLMRecordsTable for the locking rule).
func (d *DB) EnsureLLMUsageTable() error {
	return d.execEmbeddedMigration(llmUsageMigration)
}

// TaskLLMSpend is the token and turn total the in-memory task ledger would
// already have counted. One row is one turn. The ledger sees planner and worker
// completions, plus judge and compactor calls made on those contexts. Main-agent
// chat, goal decomposition, and side questions write llm_usage rows for the same
// task and never enter the ledger, so they are left out: counting them would
// tighten the turn cap after a restart. Cache read and write are not added:
// input_tokens already includes them. Every status counts, because a failed call
// is metered too.
func (d *DB) TaskLLMSpend(taskID string) (tokens, turns int64, err error) {
	if d == nil || taskID == "" {
		return 0, 0, nil
	}
	err = d.QueryRow(`SELECT COALESCE(SUM(input_tokens + output_tokens), 0), COUNT(*)
FROM llm_usage
WHERE task_id=$1 AND worker IN ('planner', 'worker', 'judge', 'compactor')`, taskID).Scan(&tokens, &turns)
	return tokens, turns, err
}

// LLMSpendBucket is one metering dimension (worker or model) of a task's
// spend, from the always-on llm_usage ledger.
type LLMSpendBucket struct {
	Key              string   `json:"key"` // worker name or model
	Calls            int64    `json:"calls"`
	InputTokens      int64    `json:"input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
	Tokens           int64    `json:"tokens"`   // input + output
	CostEUR          *float64 `json:"cost_eur"` // EUR; nil when no priced profile covers these calls
}

// LLMSpendDetail is one task's LLM metering total, sourced from the always-on
// llm_usage ledger so it survives restarts and matches the ledger exactly.
// Every row for the task counts (planner, worker, judge, compactor, main-agent
// chat, goals; success or error). That differs from TaskLLMSpend, which counts
// only planner/worker/judge/compactor rows — those feed the task turn cap and
// deliberately exclude chat so a restart never tightens it.
// CostEUR is set only when at least one call carried a priced profile; it is
// an estimate from stored per-profile EUR-per-1M prices, not an invoice.
type LLMSpendDetail struct {
	TaskID           string           `json:"task_id"`
	Calls            int64            `json:"calls"`
	InputTokens      int64            `json:"input_tokens"`
	OutputTokens     int64            `json:"output_tokens"`
	CacheReadTokens  int64            `json:"cache_read_tokens"`
	CacheWriteTokens int64            `json:"cache_write_tokens"`
	Tokens           int64            `json:"tokens"`
	Turns            int64            `json:"turns"` // task-ledger turns (planner/worker/judge/compactor rows)
	ByWorker         []LLMSpendBucket `json:"by_worker"`
	ByModel          []LLMSpendBucket `json:"by_model"`
	CostEUR          *float64         `json:"cost_eur"`
	Priced           bool             `json:"priced"`
}

// spendColumns is the shared SELECT for task spend aggregates: totals plus the
// EUR cost expression joined against stored per-profile prices.
const spendColumns = `
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0),
       COALESCE(SUM(input_tokens)+SUM(output_tokens),0),
       COALESCE(SUM(
         GREATEST(input_tokens::bigint - cache_read - cache_write, 0)::numeric/1e6*COALESCE(price_input_per_m,0)
         + output_tokens::numeric/1e6*COALESCE(price_output_per_m,0)
         + cache_read::numeric/1e6*COALESCE(price_cache_read_per_m,0)
         + cache_write::numeric/1e6*COALESCE(price_cache_write_per_m,0)
       ), 0)::float8,
       COUNT(*) FILTER (WHERE worker IN ('planner','worker','judge','compactor')),
       MAX(CASE WHEN p.name IS NOT NULL THEN 1 ELSE 0 END)
FROM llm_usage u LEFT JOIN llm_profiles p ON p.name = u.profile_name`

// TaskLLMSpendDetail returns one task's metering total with per-worker and
// per-model breakdowns and an estimated EUR cost. See LLMSpendDetail.
func (d *DB) TaskLLMSpendDetail(taskID string) (*LLMSpendDetail, error) {
	if d == nil || taskID == "" {
		return nil, nil
	}
	out := &LLMSpendDetail{TaskID: taskID}
	var priced int64
	err := d.QueryRow(spendColumns+` WHERE u.task_id=$1`, taskID).Scan(
		&out.Calls, &out.InputTokens, &out.OutputTokens, &out.CacheReadTokens,
		&out.CacheWriteTokens, &out.Tokens, &out.CostEUR, &out.Turns, &priced)
	if err != nil {
		return nil, err
	}
	out.Priced = priced == 1
	if !out.Priced || out.Calls == 0 {
		out.CostEUR = nil
	}
	out.ByWorker, err = spendBy(d, `u.worker`, taskID, out.Priced)
	if err != nil {
		return nil, err
	}
	out.ByModel, err = spendBy(d, `COALESCE(NULLIF(u.model,''),'(unknown)')`, taskID, out.Priced)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func spendBy(d *DB, keyExpr string, taskID string, priced bool) ([]LLMSpendBucket, error) {
	scan := func(rows *sql.Rows) (LLMSpendBucket, error) {
		var b LLMSpendBucket
		var priced int64
		err := rows.Scan(&b.Key, &b.Calls, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens,
			&b.CacheWriteTokens, &b.Tokens, &b.CostEUR, &priced)
		if err != nil {
			return b, err
		}
		if priced == 0 || b.Calls == 0 {
			b.CostEUR = nil
		}
		return b, nil
	}
	q := spendColumns + `
WHERE u.task_id=$1
GROUP BY ` + keyExpr + `
ORDER BY tokens DESC, key`
	rows, err := d.Query(q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LLMSpendBucket
	for rows.Next() {
		b, err := scan(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// InsertLLMUsage appends one metering row. Best-effort: callers log and continue on
// error (a lost metering row must never break the LLM call).
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	var expID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	_, err := d.Exec(`
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)`,
		u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status)
	return err
}

// TokenByModel aggregates a task's LLM token usage grouped by model, most-used
// first, from the always-on llm_usage ledger. taskID is the task registry id.
// Accurate even with per-agent model bindings, pool rotation/failover, and
// interrupted runs, since every call (success or error) is metered.
func (d *DB) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	// Keep the predicate sargable for non-empty task IDs so PostgreSQL can use
	// idx_llm_usage_model(task_id, model) instead of sequentially scanning the
	// table via COALESCE(task_id, '').
	scan := func(rows *sql.Rows) (ModelTokenStat, error) {
		var m ModelTokenStat
		err := rows.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens, &m.CacheReadTokens, &m.CacheWriteTokens)
		return m, err
	}
	if taskID == "" {
		return queryList(d, scan, `
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE task_id IS NULL OR task_id = ''
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`)
	}
	return queryList(d, scan, `
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE task_id = $1
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`, taskID)
}

// ProfileUsage aggregates the whole ledger's token spend for one LLM profile
// (global, all tasks). Powers the dashboard's per-profile token card (new source).
type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
	// CostEur is set only when the profile carries at least one price; nil = not priced.
	CostEur *float64 `json:"cost_eur,omitempty"`
}

// Input includes both cache subsets. Clamp each call before summing so that a
// gateway reporting excess cache cannot erase fresh input from another call.
// Widen before subtracting because the ledger counters are PostgreSQL integers.
const freshInputSumSQL = `SUM(GREATEST(input_tokens::bigint - cache_read - cache_write, 0))`

// profileUsageBucket keeps the pricing input internal to live and archived
// aggregates. Only the embedded ProfileUsage goes to the dashboard.
type profileUsageBucket struct {
	ProfileUsage
	FreshInputTokens *int `json:"fresh_input_tokens,omitempty"`
}

func (p profileUsageBucket) freshInput() int {
	if p.FreshInputTokens != nil {
		return *p.FreshInputTokens
	}
	// Older archives lack per-call splits. Estimate within this one archive
	// before merging it with other archives or live usage.
	return max(p.InputTokens-p.CacheReadTokens-p.CacheWriteTokens, 0)
}

// UsageByProfile returns global token spend grouped by profile name, most-used
// first. profile_name may be empty for calls made on env/non-persisted configs.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	live, err := queryList(d, func(rows *sql.Rows) (profileUsageBucket, error) {
		var p profileUsageBucket
		err := rows.Scan(&p.ProfileName, &p.Calls, &p.Tasks, &p.InputTokens, &p.OutputTokens,
			&p.CacheReadTokens, &p.CacheWriteTokens, &p.FreshInputTokens)
		return p, err
	}, `
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), `+freshInputSumSQL+`
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]profileUsageBucket, len(live))
	for _, current := range live {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			fresh := current.freshInput() + cold.freshInput()
			current.FreshInputTokens = &fresh
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	buckets := live[:0]
	for _, current := range byName {
		buckets = append(buckets, current)
	}
	if err := applyCostEur(d, buckets); err != nil {
		return nil, err
	}
	out := make([]ProfileUsage, len(buckets))
	for i, bucket := range buckets {
		out[i] = bucket.ProfileUsage
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// ProfileDayUsage is one (profile, UTC calendar day) token bucket for the daily
// chart. Unlike the activity-based chart, ts is the real call time, so this is
// actual per-day consumption rather than tokens bucketed by task creation date.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"` // YYYY-MM-DD (UTC)
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// UsageDaily returns per-(profile, day) token buckets for the past `days` days
// (default 365 when days<=0), so the dashboard can slice by profile + range.
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	out, err := queryList(d, func(rows *sql.Rows) (ProfileDayUsage, error) {
		var p ProfileDayUsage
		err := rows.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens)
		return p, err
	}, `
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY profile_name, day
ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, current := range out {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = current
		}
	}
	out = out[:0]
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// JudgeDayUsage is one UTC-day token bucket for the intercept fallback judge,
// for the config page's recent-spend sparkline.
type JudgeDayUsage struct {
	Date         string `json:"date"` // YYYY-MM-DD (UTC)
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage is the cumulative token spend of the intercept fallback judge
// (worker='judge' rows in the always-on ledger), plus a recent daily series.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns the fallback judge's all-time token totals and a
// per-day series over the past `days` days (default 30). Sourced from the
// always-on llm_usage ledger, so it is accurate across pool rotation and
// interrupted/failed judge calls. days only bounds the daily series; totals are
// all-time.
func (d *DB) JudgeUsageStats(days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	var u JudgeUsage
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'`).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens,
		&u.CacheReadTokens, &u.CacheWriteTokens)
	if err != nil {
		return JudgeUsage{}, err
	}
	u.Daily, err = queryList(d, func(rows *sql.Rows) (JudgeDayUsage, error) {
		var day JudgeDayUsage
		err := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens)
		return day, err
	}, `
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
GROUP BY day
ORDER BY day`, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	return u, nil
}

// ParseExpID turns the exploration-id segment parsed from a session string into an
// int64 (0 when empty/non-numeric, e.g. chat sessions keyed by conversation id).
func ParseExpID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// applyCostEur fills CostEur on each profile bucket from the stored per-profile
// prices (EUR per 1M tokens). Profiles without any price keep CostEur nil. The
// join is by profile name (llm_usage records the name, not the id); the first
// matching profile wins, and duplicate names are a configuration error the
// operator sees as a weird number, not a crash.
func applyCostEur(d *DB, out []profileUsageBucket) error {
	rows, err := d.Query(`SELECT name, COALESCE(price_input_per_m,0), COALESCE(price_output_per_m,0), COALESCE(price_cache_read_per_m,0), COALESCE(price_cache_write_per_m,0) FROM llm_profiles`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type prices struct{ in, outp, cr, cw float64 }
	byName := map[string]prices{}
	seen := map[string]bool{}
	for rows.Next() {
		var n string
		var pr prices
		if err := rows.Scan(&n, &pr.in, &pr.outp, &pr.cr, &pr.cw); err != nil {
			return err
		}
		if !seen[n] {
			byName[n] = pr
			seen[n] = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range out {
		pr, ok := byName[out[i].ProfileName]
		if !ok || (pr.in == 0 && pr.outp == 0 && pr.cr == 0 && pr.cw == 0) {
			continue
		}
		fresh := out[i].freshInput()
		cost := float64(fresh)/1e6*pr.in + float64(out[i].OutputTokens)/1e6*pr.outp +
			float64(out[i].CacheReadTokens)/1e6*pr.cr + float64(out[i].CacheWriteTokens)/1e6*pr.cw
		c := cost
		out[i].CostEur = &c
	}
	return nil
}
