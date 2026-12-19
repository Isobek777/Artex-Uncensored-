// Package learnharness integrates knowledge-graph memory, adaptive lessons,
// think-out-loud reasoning, path-based file attachments, background research,
// visual explanations, plugins, and cost metering.
package learnharness

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/learnharness/cost"
	"github.com/Autumn-27/artex/learnharness/file"
	"github.com/Autumn-27/artex/learnharness/graph"
	"github.com/Autumn-27/artex/learnharness/lesson"
	"github.com/Autumn-27/artex/learnharness/plugin"
	"github.com/Autumn-27/artex/learnharness/research"
	"github.com/Autumn-27/artex/learnharness/thinking"
	"github.com/Autumn-27/artex/learnharness/visual"
)

// Flags toggles the LearnHarness capabilities.
type Flags struct {
	Graph    bool
	Lesson   bool
	Thinking bool
	Files    bool
	Research bool
	Visual   bool
	Plugins  bool
	Cost     bool
}

// Options configures an Integration.
type Options struct {
	Flags Flags

	GraphPath     string
	LessonOptions lesson.Options
	ThinkingPath  string
	FileOptions   file.Options
	Research      []research.Source
	PluginRoots   []string
	CostModels    []cost.Model
}

// Integration ties the LearnHarness modules together.
type Integration struct {
	flags     Flags
	graph     *graph.Graph
	lesson    *lesson.Engine
	thinking  *thinking.Capture
	files     *file.Store
	research  *research.Registry
	plugins   *plugin.Registry
	costMeter *cost.Meter
}

// New constructs an Integration, initializing enabled modules.
func New(opts Options) (*Integration, error) {
	ig := &Integration{
		flags:     opts.Flags,
		plugins:   plugin.New(),
		costMeter: cost.New(opts.CostModels...),
		research:  research.New(opts.Research...),
	}
	var err error
	if ig.flags.Graph {
		ig.graph, err = graph.New(graph.Options{Path: opts.GraphPath})
		if err != nil {
			return nil, err
		}
	}
	if ig.flags.Lesson {
		ig.lesson = lesson.New(opts.LessonOptions)
	}
	if ig.flags.Thinking {
		ig.thinking, err = thinking.New(thinking.Options{Path: opts.ThinkingPath})
		if err != nil {
			return nil, err
		}
	}
	if ig.flags.Files {
		ig.files, err = file.New(opts.FileOptions)
		if err != nil {
			return nil, err
		}
	}
	for _, root := range opts.PluginRoots {
		if _, err := ig.plugins.Discover(root); err != nil {
			return nil, err
		}
	}
	return ig, nil
}

// Enabled returns the active capability flags.
func (i *Integration) Enabled() Flags { return i.flags }

// RecordProposition adds a proposition when the graph is enabled.
func (i *Integration) RecordProposition(in graph.PropositionInput) (graph.Proposition, error) {
	if i.graph == nil {
		return graph.Proposition{}, fmt.Errorf("learnharness: graph disabled")
	}
	return i.graph.AddProposition(in)
}

// StartReasoning begins a think-out-loud trace when enabled.
func (i *Integration) StartReasoning(taskID, sessionID string) (*thinking.Reasoning, error) {
	if i.thinking == nil {
		return nil, fmt.Errorf("learnharness: thinking disabled")
	}
	return i.thinking.Start(taskID, sessionID)
}

// Think appends a thought to a reasoning trace when enabled.
func (i *Integration) Think(r *thinking.Reasoning, kind thinking.Kind, content string, confidence float64, uncertainties, alternatives []string) (thinking.Thought, error) {
	if i.thinking == nil {
		return thinking.Thought{}, fmt.Errorf("learnharness: thinking disabled")
	}
	return i.thinking.Think(r, kind, content, confidence, uncertainties, alternatives)
}

// FinishReasoning finalizes a reasoning trace when enabled.
func (i *Integration) FinishReasoning(r *thinking.Reasoning, summary string) error {
	if i.thinking == nil {
		return fmt.Errorf("learnharness: thinking disabled")
	}
	return i.thinking.Finish(r, summary)
}

// AttachFile records a path-based attachment when enabled.
func (i *Integration) AttachFile(path string) (file.Attachment, error) {
	if i.files == nil {
		return file.Attachment{}, fmt.Errorf("learnharness: files disabled")
	}
	return i.files.Attach(path)
}

// Research runs research when enabled.
func (i *Integration) Research(ctx context.Context, q research.Query) (research.Result, error) {
	if i.research == nil {
		return research.Result{}, fmt.Errorf("learnharness: research disabled")
	}
	return i.research.Research(ctx, q)
}

// ResearchBackground starts research on a goroutine and returns a result channel.
func (i *Integration) ResearchBackground(ctx context.Context, q research.Query) <-chan research.Result {
	if i.research == nil {
		ch := make(chan research.Result, 1)
		ch <- research.Result{Query: q, Error: fmt.Errorf("learnharness: research disabled")}
		close(ch)
		return ch
	}
	return i.research.ResearchBackground(ctx, q)
}

// DiscoverPlugins scans plugin roots when enabled.
func (i *Integration) DiscoverPlugins(roots []string) ([]plugin.Plugin, error) {
	if i.plugins == nil {
		return nil, fmt.Errorf("learnharness: plugins disabled")
	}
	out := make([]plugin.Plugin, 0, len(roots))
	for _, root := range roots {
		ps, err := i.plugins.Discover(root)
		if err != nil {
			return out, err
		}
		out = append(out, ps...)
	}
	return out, nil
}

// TrackCost records token usage when enabled.
func (i *Integration) TrackCost(u cost.Usage) (float64, error) {
	if i.costMeter == nil {
		return 0, fmt.Errorf("learnharness: cost disabled")
	}
	return i.costMeter.Add(u)
}

// RunLesson executes one adaptive lesson cycle when enabled.
func (i *Integration) RunLesson(id string, evaluator lesson.Evaluator, responses map[string]string) (lesson.Cycle, error) {
	if i.lesson == nil {
		return lesson.Cycle{}, fmt.Errorf("learnharness: lesson disabled")
	}
	return i.lesson.Run(id, evaluator, responses)
}

// ExplainDiagram renders a diagram as SVG markup.
func ExplainDiagram(d visual.Diagram) string { return string(d.SVG()) }

// ExplainAnnotation renders an image annotation overlay as SVG markup.
func ExplainAnnotation(a visual.Annotation) string { return string(a.SVGOverlay()) }

// RenderDemo renders an interactive demo as a self-contained HTML page.
func RenderDemo(d visual.Demo) string { return string(d.HTML()) }

// Close releases persistent resources.
func (i *Integration) Close() error {
	// Graph and thinking captures persist synchronously; no handles to close.
	return nil
}
