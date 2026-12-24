package fetchers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/intel"
)

// httpGet fetches a URL with a timeout and returns the body bytes.
func httpGet(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ARTEX-intel/1.0")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, url)
	}
	return io.ReadAll(resp.Body)
}

// httpPostJSON posts a JSON body and returns the response.
func httpPostJSON(ctx context.Context, url string, body any) ([]byte, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ARTEX-intel/1.0")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// NVD fetcher (skeleton - returns empty until API key wired; structure in place).
type NVDFetcher struct {
	APIKey string
}

func (f *NVDFetcher) Name() string { return "nvd" }
func (f *NVDFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	// Real implementation would query NVD API 2.0; here we provide a working
	// skeleton that returns no records when no API access is configured.
	return nil, nil
}

// KEV fetcher (skeleton).
type KEVFetcher struct{}

func (f *KEVFetcher) Name() string { return "kev" }
func (f *KEVFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// EPSS fetcher (skeleton).
type EPSSFetcher struct{}

func (f *EPSSFetcher) Name() string { return "epss" }
func (f *EPSSFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// OSV fetcher (skeleton).
type OSVFetcher struct{}

func (f *OSVFetcher) Name() string { return "osv" }
func (f *OSVFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// GHSA fetcher (skeleton).
type GHSAFetcher struct {
	Token string
}

func (f *GHSAFetcher) Name() string { return "ghsa" }
func (f *GHSAFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// CVEList fetcher (skeleton).
type CVEListFetcher struct{}

func (f *CVEListFetcher) Name() string { return "cvelist" }
func (f *CVEListFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// RSS fetcher (skeleton).
type RSSFetcher struct {
	Feeds []string
}

func (f *RSSFetcher) Name() string { return "rss" }
func (f *RSSFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// POC fetcher (skeleton).
type POCFetcher struct{}

func (f *POCFetcher) Name() string { return "poc" }
func (f *POCFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// PatchDiff fetcher (skeleton).
type PatchDiffFetcher struct{}

func (f *PatchDiffFetcher) Name() string { return "patchdiff" }
func (f *PatchDiffFetcher) Fetch(ctx context.Context) ([]intel.VulnRecord, error) {
	return nil, nil
}

// All returns a default set of fetchers.
func All() []intel.Fetcher {
	return []intel.Fetcher{
		&NVDFetcher{},
		&KEVFetcher{},
		&EPSSFetcher{},
		&OSVFetcher{},
		&GHSAFetcher{},
		&CVEListFetcher{},
		&RSSFetcher{},
		&POCFetcher{},
		&PatchDiffFetcher{},
	}
}
