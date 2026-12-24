package intel

import (
	"sort"
	"strconv"
	"strings"
)

// Match matches VulnRecords against asset fingerprints using semantic rules
// (CPE, version ranges, vendor+product, keyword). No substring version hacks.
type Matcher struct{}

// NewMatcher returns a matcher that applies first-wins semantic rules.
func NewMatcher() *Matcher { return &Matcher{} }

// Match runs the matcher over records and fingerprints, returning scored pairs.
func (m *Matcher) Match(records []VulnRecord, fps []AssetFingerprint) []Match {
	var out []Match
	for _, fp := range fps {
		for _, rec := range records {
			if rec.Confidence == "low" {
				continue // RSS without CVE never spawns intents
			}
			if mt := m.matchOne(rec, fp); mt != nil {
				mt.AssetID = fp.AssetID
				mt.FeedID = rec.ID
				out = append(out, *mt)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Score > out[j].Score
	})
	return out
}

// matchOne applies first-wins rules for one record/fingerprint pair.
func (m *Matcher) matchOne(rec VulnRecord, fp AssetFingerprint) *Match {
	// 1. CPE exact match (with wildcards).
	for _, cpe := range rec.CPEs {
		if cpeMatch(cpe, fp) {
			return &Match{
				MatchOn: "cpe",
				Score:   1.0,
				Reason:  "CPE " + cpe.CPE + " matches asset " + fp.Service,
			}
		}
	}
	// 2. Version range membership.
	for _, vr := range rec.VersionRanges {
		if versionInRange(fp.Version, vr) {
			return &Match{
				MatchOn: "version_range",
				Score:   0.9,
				Reason:  "asset version " + fp.Version + " in vulnerable range",
			}
		}
	}
	// 3. Normalized vendor+product exact match.
	if fp.Vendor != "" && fp.Product != "" {
		for _, cpe := range rec.CPEs {
			if cpe.Vendor == normalizeProduct(fp.Vendor) && cpe.Product == normalizeProduct(fp.Product) {
				return &Match{
					MatchOn: "vendor_product",
					Score:   0.5,
					Reason:  "vendor+product " + fp.Vendor + "/" + fp.Product,
				}
			}
		}
	}
	// 4. Keyword in summary/description against asset service.
	if fp.Service != "" {
		haystack := strings.ToLower(rec.Summary + " " + rec.Description)
		needle := strings.ToLower(fp.Service)
		if strings.Contains(haystack, needle) {
			return &Match{
				MatchOn: "keyword",
				Score:   0.3,
				Reason:  "service keyword " + fp.Service,
			}
		}
	}
	return nil
}

// cpeMatch checks whether a CPE matches an asset fingerprint.
// Wildcards (* and -) in CPE 2.3 mean "any".
func cpeMatch(cpe CPE, fp AssetFingerprint) bool {
	if cpe.Vendor != "" && cpe.Vendor != "*" && cpe.Vendor != "-" &&
		!strings.EqualFold(normalizeProduct(cpe.Vendor), normalizeProduct(fp.Vendor)) {
		return false
	}
	if cpe.Product != "" && cpe.Product != "*" && cpe.Product != "-" &&
		!strings.EqualFold(normalizeProduct(cpe.Product), normalizeProduct(fp.Product)) {
		return false
	}
	if cpe.Version != "" && cpe.Version != "*" && cpe.Version != "-" &&
		!strings.EqualFold(cpe.Version, fp.Version) && fp.Version != "" {
		return false
	}
	return true
}

// versionInRange checks whether a version string falls within a VersionRange.
// Uses numeric component comparison; returns false on unparseable versions.
func versionInRange(version string, vr VersionRange) bool {
	if version == "" {
		return false
	}
	v, ok := parseVersion(version)
	if !ok {
		return false
	}
	// lower bound
	if vr.StartIncl != "" {
		sv, ok := parseVersion(vr.StartIncl)
		if ok && versionCompare(v, sv) < 0 {
			return false
		}
	}
	if vr.StartExcl != "" {
		sv, ok := parseVersion(vr.StartExcl)
		if ok && versionCompare(v, sv) <= 0 {
			return false
		}
	}
	// upper bound
	if vr.EndIncl != "" {
		ev, ok := parseVersion(vr.EndIncl)
		if ok && versionCompare(v, ev) > 0 {
			return false
		}
	}
	if vr.EndExcl != "" {
		ev, ok := parseVersion(vr.EndExcl)
		if ok && versionCompare(v, ev) >= 0 {
			return false
		}
	}
	return true
}

// versionPart is one numeric component of a version.
type versionPart struct {
	num  int
	rest string // trailing non-numeric (e.g. "beta", "rc1")
}

// parseVersion splits "1.24.0-beta" into numeric components for comparison.
func parseVersion(s string) ([]versionPart, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]versionPart, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		num := 0
		rest := ""
		i := 0
		for i < len(p) && p[i] >= '0' && p[i] <= '9' {
			num = num*10 + int(p[i]-'0')
			i++
		}
		rest = p[i:]
		if i == 0 && rest == "" {
			return nil, false
		}
		out = append(out, versionPart{num: num, rest: rest})
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// versionCompare compares two parsed versions. Returns -1, 0, 1.
func versionCompare(a, b []versionPart) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i].num != b[i].num {
			if a[i].num < b[i].num {
				return -1
			}
			return 1
		}
		if a[i].rest != b[i].rest {
			if a[i].rest < b[i].rest {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// itoa is a small integer-to-string helper.
func itoa(i int) string {
	return strconv.Itoa(i)
}
