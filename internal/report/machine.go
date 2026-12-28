package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/scan"
)

// JSON writes the full report. With withGraph it also includes every node and
// edge, which is the input that rules see.
func JSON(w io.Writer, rep *scan.Report, version string, withGraph bool) error {
	out := struct {
		Schema  int    `json:"schema"`
		Version string `json:"version"`
		*scan.Report
		Graph *graph.Snapshot `json:"graph,omitempty"`
	}{Schema: 1, Version: version, Report: rep}
	if rep.Findings == nil {
		rep.Findings = []finding.Finding{}
	}
	if rep.Gaps == nil {
		rep.Gaps = []analyze.Gap{}
	}
	if withGraph {
		s := rep.Graph.Snapshot()
		out.Graph = &s
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// SARIF 2.1.0 types, limited to the fields that GitHub code scanning reads.
type (
	sarifLog struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool        sarifTool         `json:"tool"`
		Results     []sarifResult     `json:"results"`
		Invocations []sarifInvocation `json:"invocations"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name    string      `json:"name"`
		Version string      `json:"version,omitempty"`
		Rules   []sarifRule `json:"rules"`
	}
	sarifRule struct {
		ID         string         `json:"id"`
		Name       string         `json:"name"`
		Short      sarifText      `json:"shortDescription"`
		Full       sarifText      `json:"fullDescription"`
		Help       sarifText      `json:"help"`
		Properties map[string]any `json:"properties"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifResult struct {
		RuleID       string             `json:"ruleId"`
		RuleIndex    int                `json:"ruleIndex"`
		Level        string             `json:"level"`
		Message      sarifText          `json:"message"`
		Locations    []sarifLocation    `json:"locations"`
		Fingerprints map[string]string  `json:"partialFingerprints"`
		CodeFlows    []sarifCodeFlow    `json:"codeFlows,omitempty"`
		Suppressions []sarifSuppression `json:"suppressions,omitempty"`
		Properties   map[string]any     `json:"properties"`
	}
	sarifLocation struct {
		Physical *sarifPhysical `json:"physicalLocation,omitempty"`
		Message  *sarifText     `json:"message,omitempty"`
	}
	sarifPhysical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region *sarifRegion `json:"region,omitempty"`
	}
	sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	sarifCodeFlow struct {
		ThreadFlows []sarifThreadFlow `json:"threadFlows"`
	}
	sarifThreadFlow struct {
		Locations []sarifFlowLocation `json:"locations"`
	}
	sarifFlowLocation struct {
		Location sarifLocation `json:"location"`
	}
	sarifSuppression struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	}
	sarifInvocation struct {
		Successful    bool                `json:"executionSuccessful"`
		Notifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
	}
	sarifNotification struct {
		Level     string          `json:"level"`
		Message   sarifText       `json:"message"`
		Locations []sarifLocation `json:"locations,omitempty"`
	}
)

// SARIF writes the findings. Notes and covered findings are left out, because
// code scanning would show each of them as an alert.
func SARIF(w io.Writer, rep *scan.Report, version string) error {
	run := sarifRun{Tool: sarifTool{sarifDriver{Name: "BlastMap", Version: version, Rules: []sarifRule{}}}, Results: []sarifResult{}}
	index := map[string]int{}
	worst := map[string]int{}
	for _, f := range rep.Findings {
		worst[f.Rule] = max(worst[f.Rule], f.Score.Total)
	}
	for i, r := range rep.Rules {
		index[r.ID] = i
		full := r.Description
		if full == "" {
			full = r.Title
		}
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID: r.ID, Name: r.ID, Short: sarifText{r.Title}, Full: sarifText{full}, Help: sarifText{r.Help},
			Properties: map[string]any{"tags": []string{"security"}, "security-severity": fmt.Sprintf("%.1f", float64(worst[r.ID])/10)},
		})
	}
	for _, f := range rep.Findings {
		if f.Severity == finding.Note || f.CoveredBy != "" || len(f.Evidence) == 0 {
			continue
		}
		res := sarifResult{
			RuleID: f.Rule, RuleIndex: index[f.Rule], Level: sarifLevel(f.Severity),
			Message:      sarifText{Clean(fmt.Sprintf("%s [%s, score %d]", f.Message, f.Confidence, f.Score.Total))},
			Locations:    []sarifLocation{location(f.Evidence[0], "")},
			Fingerprints: map[string]string{"blastmap/v1": f.ID},
			Properties:   map[string]any{"score": f.Score.Total, "confidence": f.Confidence, "why": f.Score.Why},
		}
		var flow []sarifFlowLocation
		for _, h := range f.Path {
			if len(h.Evidence) == 0 || h.Evidence[0].File == "" {
				continue
			}
			text := fmt.Sprintf("%s %s (%s)", h.How, h.To.Name, h.Confidence)
			flow = append(flow, sarifFlowLocation{location(h.Evidence[0], Clean(text))})
		}
		if len(flow) > 0 {
			res.CodeFlows = []sarifCodeFlow{{[]sarifThreadFlow{{flow}}}}
		}
		if f.Ignored != nil {
			res.Suppressions = []sarifSuppression{{"external", Clean(f.Ignored.Reason + " (until " + f.Ignored.Expires + ")")}}
		}
		run.Results = append(run.Results, res)
	}
	inv := sarifInvocation{Successful: true}
	for _, g := range rep.Gaps {
		n := sarifNotification{Level: "note", Message: sarifText{Clean("not analyzed: " + g.Message)}}
		if g.File != "" {
			n.Locations = []sarifLocation{location(graph.Evidence{File: g.File, Line: g.Line}, "")}
		}
		inv.Notifications = append(inv.Notifications, n)
	}
	run.Invocations = []sarifInvocation{inv}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{"https://json.schemastore.org/sarif-2.1.0.json", "2.1.0", []sarifRun{run}})
}

func sarifLevel(s finding.Severity) string {
	switch s {
	case finding.Critical, finding.High:
		return "error"
	case finding.Medium:
		return "warning"
	}
	return "note"
}

func location(e graph.Evidence, msg string) sarifLocation {
	l := sarifLocation{Physical: &sarifPhysical{}}
	l.Physical.Artifact.URI = (&url.URL{Path: e.File}).EscapedPath()
	if e.Line > 0 {
		l.Physical.Region = &sarifRegion{e.Line}
	}
	if msg != "" {
		l.Message = &sarifText{msg}
	}
	return l
}
