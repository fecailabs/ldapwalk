package probe

import (
	"strings"
	"time"

	"github.com/fecailabs/ldapwalk/internal/bind"
	"github.com/fecailabs/ldapwalk/internal/client"
	"github.com/fecailabs/ldapwalk/internal/search"
)

type Variant struct {
	Label  string
	Filter search.Filter
}

func (v Variant) Text() string {
	return v.Filter.String()
}

func Variants(attribute, value string) []Variant {
	variants := []Variant{
		{"baseline-equality", search.Equality(attribute, value)},
		{"suffix-wildcard", search.Substring(attribute, value, nil, "")},
		{"prefix-wildcard", search.Substring(attribute, "", nil, value)},
		{"substring", search.Substring(attribute, "", []string{value}, "")},
		{"bare-wildcard", search.Present(attribute)},
	}
	parts := strings.Split(value, ")(")
	if len(parts) >= 2 {
		var extra []search.Filter
		for _, fragment := range parts[1:] {
			if filter, ok := fragmentFilter(fragment); ok {
				extra = append(extra, filter)
			}
		}
		if len(extra) > 0 {
			head := search.Equality(attribute, parts[0])
			variants = append(variants,
				Variant{"breakout-and", search.And(append([]search.Filter{head}, extra...)...)},
				Variant{"breakout-or", search.Or(append([]search.Filter{head}, extra...)...)},
			)
		}
	}
	return variants
}

func fragmentFilter(fragment string) (search.Filter, bool) {
	name, pattern, found := strings.Cut(fragment, "=")
	if !found || name == "" {
		return search.Filter{}, false
	}
	pattern = strings.TrimSuffix(pattern, ")")
	if pattern == "*" {
		return search.Present(name), true
	}
	return search.Equality(name, pattern), true
}

type Finding struct {
	Label        string `json:"label"`
	Filter       string `json:"filter"`
	ResultCode   int    `json:"resultCode"`
	Result       string `json:"result"`
	Entries      int    `json:"entries"`
	Error        string `json:"error,omitempty"`
	ExtraEntries int    `json:"extraEntries"`
	CodeDiff     bool   `json:"codeDiff"`
}

type Report struct {
	Target    string    `json:"target"`
	Base      string    `json:"base"`
	Attribute string    `json:"attribute"`
	Value     string    `json:"value"`
	Baseline  Finding   `json:"baseline"`
	Findings  []Finding `json:"findings"`
}

func (r Report) Divergent() []Finding {
	var out []Finding
	for _, finding := range r.Findings {
		if finding.Error != "" || finding.CodeDiff || finding.ExtraEntries != 0 {
			out = append(out, finding)
		}
	}
	return out
}

func Run(conn *client.Conn, base, attribute, value string, timeout time.Duration) Report {
	report := Report{Target: conn.Addr(), Base: base, Attribute: attribute, Value: value}
	var baseline Finding
	for i, variant := range Variants(attribute, value) {
		finding := runVariant(conn, variant, base, timeout)
		if i == 0 {
			baseline = finding
			report.Baseline = finding
			continue
		}
		finding.ExtraEntries = finding.Entries - baseline.Entries
		finding.CodeDiff = finding.Error == "" && baseline.Error == "" && finding.ResultCode != baseline.ResultCode
		report.Findings = append(report.Findings, finding)
	}
	return report
}

func runVariant(conn *client.Conn, variant Variant, base string, timeout time.Duration) Finding {
	finding := Finding{Label: variant.Label, Filter: variant.Text()}
	request := search.Request{Base: base, Scope: search.ScopeSub, Filter: variant.Filter}
	entries, done, err := conn.Search(request, timeout)
	if err != nil {
		finding.Error = err.Error()
		return finding
	}
	finding.ResultCode = done.ResultCode
	finding.Result = bind.Name(done.ResultCode)
	finding.Entries = len(entries)
	return finding
}
