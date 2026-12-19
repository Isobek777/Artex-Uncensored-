// Package lesson implements an adaptive Measure -> Plan -> Teach -> Practice
// cycle for operator skill development.
package lesson

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Level is a mastery level.
type Level int

const (
	Unknown Level = iota
	Beginner
	Developing
	Competent
	Advanced
	Expert
)

// String returns the lowercase name of the level.
func (l Level) String() string {
	switch l {
	case Beginner:
		return "beginner"
	case Developing:
		return "developing"
	case Competent:
		return "competent"
	case Advanced:
		return "advanced"
	case Expert:
		return "expert"
	}
	return "unknown"
}

// Observation is a measurement of a competency.
type Observation struct {
	CompetencyID string
	Score        float64
	Notes        string
	At           time.Time
}

// Competency tracks mastery over time.
type Competency struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Level      Level     `json:"level"`
	Confidence float64   `json:"confidence"`
	Attempts   int       `json:"attempts"`
	Successes  int       `json:"successes"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Assessment is a measurement against a target level.
type Assessment struct {
	CompetencyID string
	Score        float64
	Current      Level
	Gap          Level
	Notes        string
}

// Step is one lesson activity.
type Step struct {
	Title           string
	Activity        string
	DurationMinutes int
}

// Plan is the instruction plan for an assessment.
type Plan struct {
	CompetencyID string
	Steps        []Step
	Priority     int
}

// Lesson is a plan with instructional content.
type Lesson struct {
	CompetencyID string
	Plan         Plan
	Content      string
}

// Exercise is a practice task.
type Exercise struct {
	ID           string
	CompetencyID string
	Kind         string // practical, written, scenario
	Prompt       string
	Expected     string
}

// Result is an evaluation of an exercise.
type Result struct {
	ExerciseID string
	Score      float64
	Passed     bool
	Notes      string
}

// Cycle is one complete adaptive cycle.
type Cycle struct {
	CompetencyID string
	Assessment   Assessment
	Plan         Plan
	Lesson       Lesson
	Exercises    []Exercise
	Results      []Result
	Level        Level
	Iterations   int
	Done         bool
}

// Evaluator scores an exercise response.
type Evaluator func(exercise Exercise, response string) (float64, string)

// Options configures an Engine.
type Options struct {
	MaxIterations int
	TargetLevel   Level
}

// Engine tracks competencies and runs adaptive cycles.
type Engine struct {
	mu            sync.RWMutex
	competencies  map[string]*Competency
	history       map[string][]Observation
	maxIterations int
	targetLevel   Level
}

// New creates an Engine.
func New(opts Options) *Engine {
	if opts.MaxIterations <= 0 {
		opts.MaxIterations = 3
	}
	if opts.TargetLevel <= 0 {
		opts.TargetLevel = Competent
	}
	return &Engine{
		competencies:  make(map[string]*Competency),
		history:       make(map[string][]Observation),
		maxIterations: opts.MaxIterations,
		targetLevel:   opts.TargetLevel,
	}
}

// Register adds or updates a competency.
func (e *Engine) Register(id, name string, level Level) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if c, ok := e.competencies[id]; ok {
		if name != "" {
			c.Name = name
		}
		if level > c.Level {
			c.Level = level
		}
		return
	}
	e.competencies[id] = &Competency{ID: id, Name: name, Level: level, UpdatedAt: time.Now().UTC()}
}

// Record adds an observation and updates mastery with a simple exponential
// moving average.
func (e *Engine) Record(o Observation) {
	if o.CompetencyID == "" {
		return
	}
	if o.At.IsZero() {
		o.At = time.Now().UTC()
	}
	if o.Score < 0 {
		o.Score = 0
	}
	if o.Score > 1 {
		o.Score = 1
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.history[o.CompetencyID] = append(e.history[o.CompetencyID], o)
	c, ok := e.competencies[o.CompetencyID]
	if !ok {
		c = &Competency{ID: o.CompetencyID, UpdatedAt: o.At}
		e.competencies[o.CompetencyID] = c
	}
	if c.Name == "" {
		c.Name = o.CompetencyID
	}
	c.Attempts++
	if o.Score >= 0.8 {
		c.Successes++
	}
	prev := 0.0
	if c.Level > Unknown {
		prev = float64(c.Level) / 5.0
	}
	alpha := 0.3
	score := prev*(1-alpha) + o.Score*alpha
	c.Level = Level(int(score * 5))
	if c.Level < Unknown {
		c.Level = Unknown
	}
	if c.Level > Expert {
		c.Level = Expert
	}
	c.Confidence = o.Score
	c.UpdatedAt = o.At
}

// Measure assesses a competency against the target level.
func (e *Engine) Measure(id string) Assessment {
	e.mu.RLock()
	defer e.mu.RUnlock()
	c, ok := e.competencies[id]
	if !ok {
		return Assessment{CompetencyID: id, Current: Unknown, Gap: e.targetLevel, Notes: "unmeasured"}
	}
	obs := e.history[id]
	score := 0.0
	if len(obs) > 0 {
		sum := 0.0
		for _, o := range obs {
			sum += o.Score
		}
		score = sum / float64(len(obs))
	}
	current := c.Level
	gap := e.targetLevel
	if current >= gap {
		gap = Unknown
	}
	notes := ""
	switch {
	case score >= 0.8:
		notes = "strong evidence"
	case score < 0.5:
		notes = "evidence gap"
	}
	return Assessment{CompetencyID: id, Score: score, Current: current, Gap: gap, Notes: notes}
}

// Plan builds an instruction plan for an assessment.
func (e *Engine) Plan(a Assessment) Plan {
	steps := make([]Step, 0, 4)
	if a.Gap == Unknown || a.Gap <= a.Current {
		steps = append(steps, Step{
			Title:           "Confirm mastery",
			Activity:        "Run a verification exercise at the target level.",
			DurationMinutes: 15,
		})
		return Plan{CompetencyID: a.CompetencyID, Steps: steps, Priority: 0}
	}
	steps = append(steps,
		Step{Title: "Retrain baseline", Activity: "Review the underlying model and fill the identified gap.", DurationMinutes: 25},
		Step{Title: "Guided practice", Activity: "Work a worked example with the instructor visible.", DurationMinutes: 30},
		Step{Title: "Independent practice", Activity: "Complete a comparable task without prompts.", DurationMinutes: 30},
		Step{Title: "Verification", Activity: "Measure the same competency and compare to the target.", DurationMinutes: 20},
	)
	priority := int(a.Gap)*2 + 1
	if priority > 10 {
		priority = 10
	}
	return Plan{CompetencyID: a.CompetencyID, Steps: steps, Priority: priority}
}

// Teach turns a plan into instructional content.
func (e *Engine) Teach(p Plan) Lesson {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", p.CompetencyID)
	for i, s := range p.Steps {
		fmt.Fprintf(&b, "%d. **%s** (%d min): %s\n", i+1, s.Title, s.DurationMinutes, s.Activity)
	}
	return Lesson{CompetencyID: p.CompetencyID, Plan: p, Content: b.String()}
}

// Practice generates one exercise per plan step.
func (e *Engine) Practice(l Lesson) []Exercise {
	kinds := []string{"practical", "written", "scenario"}
	out := make([]Exercise, 0, len(l.Plan.Steps))
	for i, s := range l.Plan.Steps {
		out = append(out, Exercise{
			ID:           fmt.Sprintf("%s-ex-%d", l.CompetencyID, i+1),
			CompetencyID: l.CompetencyID,
			Kind:         kinds[i%len(kinds)],
			Prompt:       fmt.Sprintf("%s (%d min)", s.Activity, s.DurationMinutes),
			Expected:     fmt.Sprintf("Evidence of %s at the target level.", s.Title),
		})
	}
	return out
}

// Run executes up to MaxIterations adaptive cycles. The evaluator scores each
// exercise response; responses is keyed by exercise ID.
func (e *Engine) Run(id string, evaluator Evaluator, responses map[string]string) (Cycle, error) {
	if evaluator == nil {
		evaluator = func(ex Exercise, resp string) (float64, string) {
			return 0, "no evaluator configured"
		}
	}
	last := Cycle{CompetencyID: id}
	for i := 0; i < e.maxIterations; i++ {
		a := e.Measure(id)
		if a.Gap == Unknown {
			last.Assessment = a
			last.Level = a.Current
			last.Done = true
			last.Iterations = i
			return last, nil
		}
		p := e.Plan(a)
		l := e.Teach(p)
		exercises := e.Practice(l)
		results := make([]Result, 0, len(exercises))
		for _, ex := range exercises {
			resp := responses[ex.ID]
			score, notes := evaluator(ex, resp)
			if score < 0 {
				score = 0
			}
			if score > 1 {
				score = 1
			}
			results = append(results, Result{ExerciseID: ex.ID, Score: score, Passed: score >= 0.8, Notes: notes})
			e.Record(Observation{CompetencyID: id, Score: score, Notes: notes, At: time.Now().UTC()})
		}
		last = Cycle{
			CompetencyID: id,
			Assessment:   a,
			Plan:         p,
			Lesson:       l,
			Exercises:    exercises,
			Results:      results,
			Iterations:   i + 1,
		}
		a2 := e.Measure(id)
		last.Assessment = a2
		last.Level = a2.Current
		if a2.Gap == Unknown {
			last.Done = true
			return last, nil
		}
	}
	last.Done = e.Measure(id).Gap == Unknown
	return last, nil
}
