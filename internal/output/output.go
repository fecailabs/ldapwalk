package output

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fecailabs/ldapwalk/internal/probe"
	"github.com/fecailabs/ldapwalk/internal/search"
)

func JSON(value any) ([]byte, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

type entriesDocument struct {
	Count      int            `json:"count"`
	Entries    []search.Entry `json:"entries"`
	ResultCode int            `json:"resultCode"`
	Truncated  bool           `json:"truncated"`
}

func Entries(entries []search.Entry, done search.Done, asJSON bool) ([]byte, error) {
	truncated := done.ResultCode == sizeLimitExceeded
	if asJSON {
		if entries == nil {
			entries = []search.Entry{}
		}
		return JSON(entriesDocument{
			Count:      len(entries),
			Entries:    entries,
			ResultCode: done.ResultCode,
			Truncated:  truncated,
		})
	}
	return []byte(EntriesText(entries, truncated)), nil
}

func EntriesText(entries []search.Entry, truncated bool) string {
	var b strings.Builder
	for _, entry := range entries {
		fmt.Fprintf(&b, "dn: %s\n", entry.DN)
		for _, attribute := range entry.Attributes {
			for _, value := range attribute.Values {
				fmt.Fprintf(&b, "%s: %s\n", attribute.Name, value)
			}
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "count: %d\n", len(entries))
	if truncated {
		b.WriteString("note: sizeLimitExceeded, results truncated\n")
	}
	return b.String()
}

const sizeLimitExceeded = 4

func Probe(report probe.Report, asJSON bool) ([]byte, error) {
	if asJSON {
		return JSON(report)
	}
	return []byte(ProbeText(report)), nil
}

func ProbeText(report probe.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "probe %s base %s attribute %s value %s\n",
		report.Target, report.Base, report.Attribute, report.Value)
	fmt.Fprintf(&b, "%-20s %-46s %-22s %7s %6s\n", "label", "filter", "result", "entries", "delta")
	writeFinding(&b, report.Baseline, "-")
	for _, finding := range report.Findings {
		delta := fmt.Sprintf("%+d", finding.ExtraEntries)
		writeFinding(&b, finding, delta)
	}
	if divergent := report.Divergent(); len(divergent) == 0 {
		fmt.Fprintf(&b, "no divergent variants\n")
	} else {
		fmt.Fprintf(&b, "%d of %d variants diverged\n", len(divergent), len(report.Findings))
	}
	return b.String()
}

func writeFinding(b *strings.Builder, finding probe.Finding, delta string) {
	if finding.Error != "" {
		fmt.Fprintf(b, "%-20s %-46s %-22s %7s %6s\n", finding.Label, finding.Filter, "error", "-", delta)
		return
	}
	fmt.Fprintf(b, "%-20s %-46s %-22s %7d %6s\n", finding.Label, finding.Filter, finding.Result, finding.Entries, delta)
}
