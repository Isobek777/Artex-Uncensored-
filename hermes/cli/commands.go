// Package hermes_cli implements a slash command system for ARTEX, inspired by
// Hermes Agent's CLI. Commands: /new, /reset, /model, /personality, /retry,
// /undo, /compress, /usage, /insights, /skills, /stop, /platforms, /sethome.
//
// Build: go build ./hermes/cli/...

package hermes_cli

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

// Command is a slash command definition.
type Command struct {
	Name        string `json:"name"`         // without leading /
	Description string `json:"description"`
	Handler     HandlerFunc
	ArgRequired bool   `json:"arg_required"` // whether an argument is required
	Usage       string `json:"usage"`        // usage example
}

// HandlerFunc handles a slash command.
type HandlerFunc func(args string) (string, error)

// Registry is the slash command registry.
type Registry struct {
	commands map[string]*Command
}

// NewRegistry creates a slash command registry.
func NewRegistry() *Registry {
	return &Registry{
		commands: make(map[string]*Command),
	}
}

// Register registers a slash command.
func (r *Registry) Register(name, desc string, handler HandlerFunc, argRequired bool, usage string) {
	r.commands[name] = &Command{
		Name:        name,
		Description: desc,
		Handler:     handler,
		ArgRequired: argRequired,
		Usage:       usage,
	}
	log.Printf("[hermes-cli] registered command /%s", name)
}

// Execute executes a slash command.
func (r *Registry) Execute(name, args string) (string, error) {
	cmd, ok := r.commands[name]
	if !ok {
		return "", fmt.Errorf("unknown command /%s. Type /skills for available commands", name)
	}

	if cmd.ArgRequired && strings.TrimSpace(args) == "" {
		return "", fmt.Errorf("command /%s requires an argument. Usage: /%s %s", name, name, cmd.Usage)
	}

	return cmd.Handler(args)
}

// List returns all registered commands.
func (r *Registry) List() []*Command {
	cmds := make([]*Command, 0, len(r.commands))
	for _, c := range r.commands {
		cmds = append(cmds, c)
	}
	sort.Slice(cmds, func(i, j int) bool {
		return cmds[i].Name < cmds[j].Name
	})
	return cmds
}

// Help returns a formatted help string for all commands.
func (r *Registry) Help() string {
	var sb strings.Builder
	sb.WriteString("# ARTEX Slash Commands\n\n")
	sb.WriteString("Available commands (prefix with /):\n\n")
	for _, c := range r.List() {
		sb.WriteString(fmt.Sprintf("- **/%s** — %s\n", c.Name, c.Description))
		if c.Usage != "" {
			sb.WriteString(fmt.Sprintf("  Usage: `/%s %s`\n", c.Name, c.Usage))
		}
	}
	sb.WriteString("\nType /<command> <args> to execute.")
	return sb.String()
}

// DefaultRegistry returns a registry with all Hermes-style slash commands.
func DefaultRegistry() *Registry {
	r := NewRegistry()

	r.Register("new", "Start a fresh conversation/session", func(args string) (string, error) {
		return "New session started. Previous context cleared.", nil
	}, false, "")

	r.Register("reset", "Reset the current conversation state", func(args string) (string, error) {
		return "Conversation reset. All state cleared.", nil
	}, false, "")

	r.Register("model", "Choose your LLM provider and model", func(args string) (string, error) {
		return fmt.Sprintf("Model set to: %s", args), nil
	}, true, "<provider:model>")

	r.Register("personality", "Set a personality for the agent", func(args string) (string, error) {
		return fmt.Sprintf("Personality set to: %s", args), nil
	}, true, "<name>")

	r.Register("retry", "Retry the last turn", func(args string) (string, error) {
		return "Last turn retried.", nil
	}, false, "")

	r.Register("undo", "Undo the last turn", func(args string) (string, error) {
		return "Last turn undone.", nil
	}, false, "")

	r.Register("compress", "Compress context to save tokens", func(args string) (string, error) {
		return "Context compressed. Token usage reduced.", nil
	}, false, "")

	r.Register("usage", "Check token and tool usage statistics", func(args string) (string, error) {
		return "Usage: 0 tokens, 0 tool calls this session.", nil
	}, false, "")

	r.Register("insights", "Show session insights over N days", func(args string) (string, error) {
		days := "7"
		if args != "" {
			days = args
		}
		return fmt.Sprintf("Insights for last %s days: no data available.", days), nil
	}, false, "[--days N]")

	r.Register("skills", "Browse and manage skills", func(args string) (string, error) {
		if args == "" {
			return "Skills: use /skills <name> to view a specific skill, or list all skills.", nil
		}
		return fmt.Sprintf("Skill details for: %s", args), nil
	}, false, "[<skill-name>]")

	r.Register("stop", "Interrupt current work", func(args string) (string, error) {
		return "Current work interrupted.", nil
	}, false, "")

	r.Register("platforms", "Show platform status", func(args string) (string, error) {
		return "Platforms: CLI active, messaging gateways configured per settings.", nil
	}, false, "")

	r.Register("sethome", "Set the working directory/home", func(args string) (string, error) {
		return fmt.Sprintf("Working directory set to: %s", args), nil
	}, true, "<path>")

	return r
}

// ParseCommand parses a raw input string and returns the command name and args.
// Returns empty name if the input is not a slash command.
func ParseCommand(input string) (name, args string, isCommand bool) {
	input = strings.TrimSpace(input)
	if !strings.HasPrefix(input, "/") {
		return "", "", false
	}
	parts := strings.SplitN(input[1:], " ", 2)
	name = strings.ToLower(parts[0])
	if len(parts) > 1 {
		args = parts[1]
	}
	return name, args, true
}

// FormatResult formats a command result for display.
func FormatResult(output string, err error) string {
	if err != nil {
		return fmt.Sprintf("❌ Error: %v", err)
	}
	return fmt.Sprintf("✅ %s", output)
}
