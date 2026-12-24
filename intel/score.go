package intel

import (
	"math"
	"time"
)

// norm01 clamps a value to [0,1].
func norm01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// normCVSS normalizes CVSS (0..10) to 0..1.
func normCVSS(v float64) float64 {
	if v <= 0 {
		return 0
	}
	return norm01(v / 10.0)
}

// Priority computes the priority score (0..1) for a vulnerability.
func Priority(in PriorityInputs) float64 {
	cvss := normCVSS(in.CVSS)
	epss := norm01(in.EPSS)
	kev := 0.0
	if in.KEV {
		kev = 1.0
	}
	poc := 0.0
	if in.PoC {
		poc = 1.0
	}
	reach := 0.0
	if in.ReachableExternally {
		reach = 1.0
	}
	auth := 0.0
	if in.AuthRequired {
		auth = 1.0
	}
	crit := float64(in.AssetCriticality) / 5.0
	if crit < 0 {
		crit = 0
	}
	if crit > 1 {
		crit = 1
	}
	fresh := 1.0
	if in.FreshnessDays > 7 {
		fresh = 1.0 - (float64(in.FreshnessDays-7) / 83.0)
		if fresh < 0 {
			fresh = 0
		}
	}
	score := 0.30*cvss + 0.20*epss + 0.15*kev + 0.10*poc +
		0.10*reach + 0.05*auth + 0.05*crit + 0.05*fresh
	return norm01(score)
}

// FreshnessDays computes days since publication relative to now.
func FreshnessDays(published time.Time, now time.Time) int {
	if published.IsZero() {
		return 90
	}
	d := now.Sub(published).Hours() / 24.0
	if d < 0 {
		return 0
	}
	return int(math.Floor(d))
}
