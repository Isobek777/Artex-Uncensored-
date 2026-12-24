package intel

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// normalizeProduct canonicalizes a vendor/product name for comparison.
func normalizeProduct(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "_", " ")
	s = strings.ReplaceAll(s, "-", " ")
	s = strings.ReplaceAll(s, ".", " ")
	s = strings.Join(strings.Fields(s), " ")
	alias := map[string]string{
		"http server":            "httpd",
		"httpd":                  "httpd",
		"apache http server":     "httpd",
		"openssl":                "openssl",
		"libssl":                 "openssl",
		"mysql server":           "mysql",
		"mariadb":                "mariadb",
		"postgresql":             "postgres",
		"nginx":                  "nginx",
		"node js":                "node",
		"nodejs":                 "node",
		"python":                 "python",
		"java":                   "java",
		"jdk":                    "java",
		"oracle jdk":             "java",
	}
	if v, ok := alias[s]; ok {
		return v
	}
	return s
}

// cpeParts parses a CPE 2.3 string into vendor/product/version.
func cpeParts(cpe string) (vendor, product, version string, ok bool) {
	if !strings.HasPrefix(cpe, "cpe:2.3:") {
		return "", "", "", false
	}
	rest := strings.TrimPrefix(cpe, "cpe:2.3:")
	parts := strings.Split(rest, ":")
	if len(parts) < 5 {
		return "", "", "", false
	}
	return parts[1], parts[2], parts[3], true
}

// timeOrZero parses RFC3339 or date-only timestamps.
func timeOrZero(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err == nil {
		return t
	}
	t, err = time.Parse("2006-01-02", s)
	if err == nil {
		return t
	}
	return time.Time{}
}

// floatPtr coerces a JSON number to float64.
func floatPtr(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		var f float64
		fmt.Sscanf(x, "%f", &f)
		return f
	case nil:
		return 0
	default:
		return 0
	}
}

// boolPtr coerces JSON truthy values to bool.
func boolPtr(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return strings.ToLower(strings.TrimSpace(x)) == "true" || x == "1"
	case nil:
		return false
	default:
		return false
	}
}

// stringPtr coerces JSON to string.
func stringPtr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// stringList extracts []string from a JSON array of strings/objects.
func stringList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		switch s := x.(type) {
		case string:
			out = append(out, s)
		default:
			b, _ := json.Marshal(x)
			out = append(out, string(b))
		}
	}
	return out
}

func jsonMap(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return m
}

func jsonArray(v any) []any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	return arr
}

type nvdCpeMatch struct {
	Vulnerable           bool   `json:"vulnerable"`
	Criteria             string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
}

// normalizeNVD converts an NVD API 2.0 CVE item into a VulnRecord.
func normalizeNVD(item map[string]any) *VulnRecord {
	cve := jsonMap(item["cve"])
	id := stringPtr(cve["id"])
	desc := ""
	if descs := jsonArray(cve["descriptions"]); len(descs) > 0 {
		if d, ok := descs[0].(map[string]any); ok {
			desc = stringPtr(d["value"])
		}
	}
	cvssV2 := 0.0
	cvssV3 := 0.0
	cvssV4 := 0.0
	if metrics := jsonMap(item["metrics"]); metrics != nil {
		if cvss2 := jsonArray(metrics["cvssMetricV2"]); len(cvss2) > 0 {
			if m, ok := cvss2[0].(map[string]any); ok {
				if data := jsonMap(m["cvssData"]); data != nil {
					cvssV2 = floatPtr(data["baseScore"])
				}
			}
		}
		if cvss31 := jsonArray(metrics["cvssMetricV31"]); len(cvss31) > 0 {
			if m, ok := cvss31[0].(map[string]any); ok {
				if data := jsonMap(m["cvssData"]); data != nil {
					cvssV3 = floatPtr(data["baseScore"])
				}
			}
		}
		if cvss30 := jsonArray(metrics["cvssMetricV30"]); len(cvss30) > 0 {
			if m, ok := cvss30[0].(map[string]any); ok {
				if data := jsonMap(m["cvssData"]); data != nil {
					cvssV3 = floatPtr(data["baseScore"])
				}
			}
		}
		if cvss40 := jsonArray(metrics["cvssMetricV40"]); len(cvss40) > 0 {
			if m, ok := cvss40[0].(map[string]any); ok {
				if data := jsonMap(m["cvssData"]); data != nil {
					cvssV4 = floatPtr(data["baseScore"])
				}
			}
		}
	}
	var cpes []CPE
	var ranges []VersionRange
	if configs := jsonArray(item["configurations"]); len(configs) > 0 {
		if conf, ok := configs[0].(map[string]any); ok {
			if nodes := jsonArray(conf["nodes"]); len(nodes) > 0 {
				if node, ok := nodes[0].(map[string]any); ok {
					if cpeMatches := jsonArray(node["cpeMatch"]); len(cpeMatches) > 0 {
						for _, cm := range cpeMatches {
							m, ok := cm.(map[string]any)
							if !ok {
								continue
							}
							if !boolPtr(m["vulnerable"]) {
								continue
							}
							criteria := stringPtr(m["criteria"])
							vendor, product, version, ok := cpeParts(criteria)
							if !ok {
								continue
							}
							cpes = append(cpes, CPE{
								CPE:     criteria,
								Vendor:  normalizeProduct(vendor),
								Product: normalizeProduct(product),
								Version: version,
							})
							ranges = append(ranges, VersionRange{
								StartIncl:    stringPtr(m["versionStartIncluding"]),
								StartExcl:    stringPtr(m["versionStartExcluding"]),
								EndIncl:      stringPtr(m["versionEndIncluding"]),
								EndExcl:      stringPtr(m["versionEndExcluding"]),
							})
						}
					}
				}
			}
		}
	}
	published := timeOrZero(stringPtr(item["published"]))
	modified := timeOrZero(stringPtr(item["lastModified"]))
	var refs []Ref
	if refArr := jsonArray(cve["references"]); len(refArr) > 0 {
		for _, r := range refArr {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			refs = append(refs, Ref{
				URL:   stringPtr(rm["url"]),
				Label: stringPtr(rm["source"]),
			})
		}
	}
	return &VulnRecord{
		Source:        "nvd",
		SourceID:      id,
		CveID:         id,
		CVSSv2:        cvssV2,
		CVSSv3:        cvssV3,
		CVSSv4:        cvssV4,
		Severity:      stringPtr(cve["vulnStatus"]),
		Summary:       desc,
		Description:   desc,
		Published:     published,
		Modified:      modified,
		References:    refs,
		CPEs:          cpes,
		VersionRanges: ranges,
		Confidence:    "high",
		Raw:           item,
		FetchedAt:     time.Now(),
	}
}

// normalizeKEV converts a CISA KEV catalog entry into a VulnRecord.
func normalizeKEV(entry map[string]any) *VulnRecord {
	id := stringPtr(entry["cveID"])
	desc := stringPtr(entry["vulnerabilityName"])
	if desc == "" {
		desc = id
	}
	product := normalizeProduct(stringPtr(entry["vendorProject"]))
	if p := stringPtr(entry["product"]); p != "" {
		product = normalizeProduct(p)
	}
	dateAdded := timeOrZero(stringPtr(entry["dateAdded"]))
	var cpes []CPE
	if product != "" {
		cpes = append(cpes, CPE{Vendor: product, Product: product, Version: ""})
	}
	return &VulnRecord{
		Source:        "kev",
		SourceID:      id,
		CveID:         id,
		KEV:           true,
		Severity:      "high",
		Summary:       desc,
		Description:   desc,
		Modified:      dateAdded,
		CPEs:          cpes,
		Confidence:    "high",
		Raw:           entry,
		FetchedAt:     time.Now(),
	}
}

// normalizeGHSA converts a GitHub Advisory Database entry into a VulnRecord.
func normalizeGHSA(advisory map[string]any) *VulnRecord {
	ghsaID := stringPtr(advisory["ghsaId"])
	cveID := ""
	if cves := jsonArray(advisory["cveIds"]); len(cves) > 0 {
		cveID = stringPtr(cves[0])
	}
	summary := stringPtr(advisory["summary"])
	desc := stringPtr(advisory["advisory"])
	if desc == "" {
		desc = summary
	}
	cvss := 0.0
	if cvssArr := jsonArray(advisory["cvss"]); len(cvssArr) > 0 {
		if cvss0, ok := cvssArr[0].(map[string]any); ok {
			cvss = floatPtr(cvss0["score"])
		}
	}
	severity := stringPtr(advisory["severity"])
	published := timeOrZero(stringPtr(advisory["publishedAt"]))
	modified := timeOrZero(stringPtr(advisory["updatedAt"]))
	var refs []Ref
	if refsArr := jsonArray(advisory["references"]); len(refsArr) > 0 {
		for _, r := range refsArr {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			refs = append(refs, Ref{
				URL:   stringPtr(rm["url"]),
				Label: stringPtr(rm["source"]),
			})
		}
	}
	var cpes []CPE
	if affected := jsonArray(advisory["affected"]); len(affected) > 0 {
		for _, a := range affected {
			am, ok := a.(map[string]any)
			if !ok {
				continue
			}
			pkgMap, _ := am["package"].(map[string]any)
			name := stringPtr(pkgMap["name"])
			ecosystem := stringPtr(pkgMap["ecosystem"])
			product := normalizeProduct(name)
			if ecosystem != "" {
				product = normalizeProduct(ecosystem + " " + name)
			}
			versions := stringList(am["versions"])
			for _, v := range versions {
				cpes = append(cpes, CPE{Vendor: ecosystem, Product: product, Version: v})
			}
			if len(versions) == 0 {
				cpes = append(cpes, CPE{Vendor: ecosystem, Product: product, Version: ""})
			}
		}
	}
	return &VulnRecord{
		Source:        "ghsa",
		SourceID:      ghsaID,
		CveID:         cveID,
		CVSSv3:        cvss,
		Severity:      severity,
		Summary:       summary,
		Description:   desc,
		Published:     published,
		Modified:      modified,
		References:    refs,
		CPEs:          cpes,
		Confidence:    "high",
		Raw:           advisory,
		FetchedAt:     time.Now(),
	}
}

// normalizeOSV converts an OSV.dev vulnerability entry into a VulnRecord.
func normalizeOSV(vuln map[string]any) *VulnRecord {
	id := stringPtr(vuln["id"])
	summary := stringPtr(vuln["summary"])
	desc := stringPtr(vuln["details"])
	if desc == "" {
		desc = summary
	}
	published := timeOrZero(stringPtr(vuln["published"]))
	modified := timeOrZero(stringPtr(vuln["modified"]))
	var cpes []CPE
	var ranges []VersionRange
	if affected := jsonArray(vuln["affected"]); len(affected) > 0 {
		for _, a := range affected {
			am, ok := a.(map[string]any)
			if !ok {
				continue
			}
			pkgMap, _ := am["package"].(map[string]any)
			name := stringPtr(pkgMap["name"])
			ecosystem := stringPtr(pkgMap["ecosystem"])
			product := normalizeProduct(name)
			if ecosystem != "" {
				product = normalizeProduct(ecosystem + " " + name)
			}
			if rangesArr := jsonArray(am["ranges"]); len(rangesArr) > 0 {
				for _, r := range rangesArr {
					rm, ok := r.(map[string]any)
					if !ok {
						continue
					}
					var startIncl, startExcl, endIncl, endExcl string
					if events := jsonArray(rm["events"]); len(events) > 0 {
						for _, e := range events {
							em, ok := e.(map[string]any)
							if !ok {
								continue
							}
							switch v := stringPtr(em["introduced"]); v {
							case "":
							default:
								if startIncl == "" {
									startIncl = v
								}
							}
							if v := stringPtr(em["fixed"]); v != "" {
								endExcl = v
							}
							if v := stringPtr(em["last_affected"]); v != "" {
								endIncl = v
							}
							if v := stringPtr(em["limit"]); v != "" {
								startExcl = v
							}
						}
					}
					ranges = append(ranges, VersionRange{
						StartIncl: startIncl,
						StartExcl: startExcl,
						EndIncl:   endIncl,
						EndExcl:   endExcl,
					})
				}
			}
			if versions := stringList(am["versions"]); len(versions) > 0 {
				for _, v := range versions {
					cpes = append(cpes, CPE{Vendor: ecosystem, Product: product, Version: v})
				}
			} else {
				cpes = append(cpes, CPE{Vendor: ecosystem, Product: product, Version: ""})
			}
		}
	}
	cveID := ""
	if aliases := stringList(vuln["aliases"]); len(aliases) > 0 {
		for _, a := range aliases {
			if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
				cveID = a
				break
			}
		}
	}
	source := "osv"
	if strings.HasPrefix(id, "GHSA-") {
		source = "ghsa"
	} else if strings.HasPrefix(id, "CVE-") {
		source = "nvd"
	}
	return &VulnRecord{
		Source:        source,
		SourceID:      id,
		CveID:         cveID,
		Severity:      stringPtr(vuln["severity"]),
		Summary:       summary,
		Description:   desc,
		Published:     published,
		Modified:      modified,
		References:    nil,
		CPEs:          cpes,
		VersionRanges: ranges,
		Confidence:    "high",
		Raw:           vuln,
		FetchedAt:     time.Now(),
	}
}

// normalizeRSS converts an RSS news item into a VulnRecord with low confidence.
func normalizeRSS(item map[string]any, source string) *VulnRecord {
	title := stringPtr(item["title"])
	link := stringPtr(item["link"])
	desc := stringPtr(item["description"])
	pub := timeOrZero(stringPtr(item["pubDate"]))
	if pub.IsZero() {
		pub = timeOrZero(stringPtr(item["published"]))
	}
	var refs []Ref
	if link != "" {
		refs = []Ref{{URL: link, Label: source}}
	}
	return &VulnRecord{
		Source:      "rss",
		SourceID:    link,
		CveID:       "",
		Severity:    "",
		Summary:     title,
		Description: desc,
		Published:   pub,
		Modified:    pub,
		References:  refs,
		Confidence:  "low",
		Raw:         item,
		FetchedAt:   time.Now(),
	}
}

// PoCRecord is a parsed pointer to an actual PoC artifact.
type PoCRecord struct {
	CveID  string
	Source string
	Ref    string
	Type   string
	URL    string
}

// parsePOCList normalizes a raw list of PoC pointers into PoCRecord values.
func parsePOCList(cveID string, raw any) []PoCRecord {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]PoCRecord, 0, len(arr))
	for _, x := range arr {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, PoCRecord{
			CveID:  cveID,
			Source: stringPtr(m["source"]),
			Ref:    stringPtr(m["ref"]),
			Type:   stringPtr(m["type"]),
			URL:    stringPtr(m["url"]),
		})
	}
	return out
}
