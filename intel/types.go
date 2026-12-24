package intel

import (
	"context"
	"time"
)

// VulnRecord is the unified normalized vulnerability record emitted by every
// fetcher. Fields not present in a given source are left zero-valued.
type VulnRecord struct {
	ID            int64
	Source        string
	SourceID      string
	CveID         string
	CVSSv2        float64
	CVSSv3        float64
	CVSSv4        float64
	EPSS          float64
	KEV           bool
	PoC           bool
	Severity      string
	Summary       string
	Description   string
	Published     time.Time
	Modified      time.Time
	References    []Ref
	CPEs          []CPE
	Affected      []Affected
	VersionRanges []VersionRange
	Confidence    string // "high" | "low"
	Raw           map[string]any
	FetchedAt     time.Time
}

type Ref struct {
	URL  string `json:"url"`
	Label string `json:"label,omitempty"`
}

type CPE struct {
	CPE      string `json:"cpe"`
	Product  string `json:"product"`
	Vendor   string `json:"vendor"`
	Version  string `json:"version"`
}

type Affected struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

type VersionRange struct {
	StartIncl string `json:"start_incl,omitempty"`
	StartExcl string `json:"start_excl,omitempty"`
	EndIncl   string `json:"end_incl,omitempty"`
	EndExcl   string `json:"end_excl,omitempty"`
}

// AssetFingerprint describes an asset's software surface for matching.
type AssetFingerprint struct {
	AssetID        int64
	Vendor         string
	Product        string
	Version        string
	CPE            string
	Service        string
	EnvTag         string // prod | staging | dev
	Exposed        bool   // reachable from outside
	AuthReq        bool   // auth required to reach the surface
}

// Match is a CVE↔asset pairing emitted by the matcher.
type Match struct {
	FeedID  int64
	AssetID int64
	MatchOn string
	Score   float64
	Reason  string
}

// MatchWithFeed is a Match joined with its source VulnRecord for planner output.
type MatchWithFeed struct {
	Match
	Feed VulnRecord
}

// POCRef is a pointer to an actual PoC/exploit artifact.
type POCRef struct {
	Source string `json:"source"` // trickest, nomi-sec, cvemon, searchsploit, msf, nuclei
	Ref    string `json:"ref"`    // url or module path
	Type   string `json:"type"`   // python, ruby, c, nuclei-template, msf-module
	URL    string `json:"url,omitempty"`
}

// PriorityInputs are the factors that feed the priority score.
type PriorityInputs struct {
	CVSS                float64
	EPSS                float64
	KEV                 bool
	PoC                 bool
	AssetCriticality    int     // 1..5
	ReachableExternally bool
	AuthRequired        bool
	FreshnessDays       int
}

// Fetcher pulls vulnerability records from a single source.
type Fetcher interface {
	Name() string
	Fetch(ctx context.Context) ([]VulnRecord, error)
}

// MatchLister exposes stored matches to the agent ToolSet for graph_overview.
// Nil implementation means the intel_matches field is omitted.
type MatchLister interface {
	ListMatches(taskID int64, limit int) ([]MatchWithFeed, error)
}
