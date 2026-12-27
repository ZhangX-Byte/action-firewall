package watch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/policy"
)

// Finding codes surfaced by Watch Replay Diff before publishing.
const (
	FindingInterference      = "INTERFERENCE_DETECTED"
	FindingNewExternalNotify = "NEW_EXTERNAL_NOTIFY"
	FindingSummaryExposed    = "SUMMARY_EXPOSED"
	FindingEvalErrors        = "EVAL_ERRORS"
	FindingPartial           = "PARTIAL"
	FindingNothingReplayed   = "NOTHING_REPLAYED"
)

// ReplaySample is one evaluation input for dual-track Watch Replay Diff.
type ReplayEvent struct {
	Stage Stage
	State string
}
type ReplaySample struct {
	Events []ReplayEvent
	Name   string
	Policy policy.EvaluationInput
	// SkipReason marks a historical row that could not be replayed faithfully
	// (e.g. FACTS_REDACTED, FACTS_MISSING, USAGE_MISSING, UNPARSEABLE_ACTION).
	SkipReason string
}

// AlertDiffCase summarizes per-sample baseline vs candidate Watch changes.
type AlertDiffCase struct {
	Case             string        `json:"case"`
	BusinessDecision string        `json:"business_decision"`
	DecisionChanged  bool          `json:"decision_changed,omitempty"`
	InterferenceNote string        `json:"interference_note,omitempty"`
	Added            []Hit         `json:"added,omitempty"`
	Removed          []Hit         `json:"removed,omitempty"`
	Modified         []ModifiedHit `json:"modified,omitempty"`
	CandidateErrors  []EvalError   `json:"candidate_errors,omitempty"`
	Changed          bool          `json:"changed"`
}

// ModifiedHit describes a Watch ID that matched in both baseline and candidate
// with a changed severity, channel set, or summary exposure.
type ModifiedHit struct {
	WatchID              string         `json:"watch_id"`
	WatchName            string         `json:"watch_name"`
	BeforeSeverity       Severity       `json:"before_severity"`
	AfterSeverity        Severity       `json:"after_severity"`
	BeforeNotify         []NotifyTarget `json:"before_notify,omitempty"`
	AfterNotify          []NotifyTarget `json:"after_notify,omitempty"`
	SummaryExposureAdded bool           `json:"summary_exposure_added,omitempty"`
	ExternalChannelAdded bool           `json:"external_channel_added,omitempty"`
}

// ReplayReport is the full dual-track comparison of baseline vs candidate Watches.
// BusinessDecisionsChanged is ALWAYS computed by real execution comparison, never hardcoded.
type ReplayReport struct {
	TenantID                 string          `json:"tenant_id,omitempty"`
	Tool                     string          `json:"tool"`
	PolicyVersion            string          `json:"policy_version"`
	BaseWatchVersion         string          `json:"base_watch_version"`
	BaseSeq                  uint64          `json:"base_seq"`
	ExpiresAt                int64           `json:"expires_at,omitempty"` // Unix seconds, for online replay
	CandidateWatchVersion    string          `json:"candidate_watch_version"`
	CandidateYAMLHash        string          `json:"candidate_yaml_sha256,omitempty"`
	SampleSource             string          `json:"sample_source,omitempty"`
	WindowDays               int             `json:"window_days,omitempty"`
	WindowFrom               string          `json:"window_from,omitempty"`
	WindowTo                 string          `json:"window_to,omitempty"`
	SampledCount             int             `json:"sampled_count"`
	TotalSamples             int             `json:"total_samples"`
	ReplayedSamples          int             `json:"replayed_samples"`
	BusinessDecisionsChanged int             `json:"business_decisions_changed"`
	AlertsAdded              int             `json:"alerts_added"`
	AlertsRemoved            int             `json:"alerts_removed"`
	SeverityChanged          int             `json:"severity_changed"`
	ChannelsChanged          int             `json:"channels_changed"`
	SummaryExposureChanged   int             `json:"summary_exposure_changed"`
	EvaluationErrors         int             `json:"evaluation_errors"`
	SkippedSamples           map[string]int  `json:"skipped_samples,omitempty"`
	Findings                 []string        `json:"findings,omitempty"`
	Cases                    []AlertDiffCase `json:"cases,omitempty"`
	ReportHash               string          `json:"report_hash"`
}

// ReplayInput specifies the exact scope bound into ReplayReport.ReportHash.
type ReplayInput struct {
	TenantID      string
	BaseSeq       uint64
	ExpiresAt     int64
	SampleSource  string
	WindowDays    int
	WindowFrom    string
	WindowTo      string
	PolicyEngine  *policy.Engine
	BaseWatch     *Engine
	CandWatch     *Engine
	CandidateYAML []byte
	Samples       []ReplaySample
}

// Replay executes both policyEngine and watch engines against every sample and
// verifies zero business decision interference alongside Watch alert diffs.
func Replay(ctx context.Context, in ReplayInput) (ReplayReport, error) {
	pol := in.PolicyEngine
	toolName := ""
	policyVer := ""
	if pol != nil {
		toolName = pol.Definition().Tool.Name
		policyVer = pol.Version()
	}
	baseVer := ""
	if in.BaseWatch != nil {
		baseVer = in.BaseWatch.Version()
	}
	candVer := ""
	if in.CandWatch != nil {
		candVer = in.CandWatch.Version()
	}
	yamlHash := ""
	if len(in.CandidateYAML) > 0 {
		sum := sha256.Sum256(in.CandidateYAML)
		yamlHash = hex.EncodeToString(sum[:])
	}

	rep := ReplayReport{
		TenantID:              in.TenantID,
		BaseSeq:               in.BaseSeq,
		ExpiresAt:             in.ExpiresAt,
		Tool:                  toolName,
		PolicyVersion:         policyVer,
		BaseWatchVersion:      baseVer,
		CandidateWatchVersion: candVer,
		CandidateYAMLHash:     yamlHash,
		SampleSource:          in.SampleSource,
		WindowDays:            in.WindowDays,
		WindowFrom:            in.WindowFrom,
		WindowTo:              in.WindowTo,
		SampledCount:          len(in.Samples),
		TotalSamples:          len(in.Samples),
		SkippedSamples:        map[string]int{},
	}

	hasNewExternal := false
	hasNewSummary := false

	// Static rule-level check for new external notifications / summary exposure even when 0 samples hit.
	if in.CandWatch != nil {
		baseTargets := map[string]map[string]bool{} // watch_id -> channel -> include_summary
		if in.BaseWatch != nil {
			for _, r := range in.BaseWatch.RuleSummaries() {
				m := map[string]bool{}
				for _, t := range r.Notify {
					m[t.Channel] = t.IncludeSummary
				}
				baseTargets[r.ID] = m
			}
		}
		// Removing the only veto from a shared channel can expose summaries
		// without adding or editing the rule that requested them.
		canExport := map[string]bool{}
		for _, r := range in.CandWatch.RuleSummaries() {
			prev := baseTargets[r.ID]
			for _, t := range r.Notify {
				prevSummary, existed := prev[t.Channel]
				if !existed {
					hasNewExternal = true
				}
				if t.IncludeSummary {
					canExport[t.Channel] = true
					if !prevSummary {
						hasNewSummary = true
					}
				}
				delete(prev, t.Channel)
			}
		}
		for _, removed := range baseTargets {
			for channel, previouslyIncluded := range removed {
				if !previouslyIncluded && canExport[channel] {
					hasNewSummary = true
				}
			}
		}
	}

	skippedTotal := 0
	for _, sample := range in.Samples {
		if sample.SkipReason != "" {
			rep.SkippedSamples[sample.SkipReason]++
			skippedTotal++
			continue
		}
		rep.ReplayedSamples++

		// Run real baseline pass (policy + baseWatch) on cloned input.
		basePolIn := clonePolicyInput(sample.Policy)
		var basePolRes policy.Result
		if pol != nil {
			basePolRes = pol.Evaluate(ctx, basePolIn)
		}
		var baseWatchRes Result
		if in.BaseWatch != nil {
			baseWatchRes = replayEvents(ctx, in.BaseWatch, toWatchInput(basePolIn, basePolRes), sample.Events)
		}

		// Run real candidate pass (policy + candWatch) on fresh cloned input.
		candPolIn := clonePolicyInput(sample.Policy)
		var candPolRes policy.Result
		if pol != nil {
			candPolRes = pol.Evaluate(ctx, candPolIn)
		}
		var candWatchRes Result
		if in.CandWatch != nil {
			candWatchRes = replayEvents(ctx, in.CandWatch, toWatchInput(candPolIn, candPolRes), sample.Events)
		}

		diffCase := AlertDiffCase{
			Case:             sample.Name,
			BusinessDecision: string(candPolRes.Decision),
			CandidateErrors:  candWatchRes.Errors,
		}
		if note := compareBusinessResult(basePolRes, candPolRes); note != "" {
			diffCase.DecisionChanged = true
			diffCase.InterferenceNote = note
			diffCase.Changed = true
			rep.BusinessDecisionsChanged++
		}
		rep.EvaluationErrors += len(candWatchRes.Errors)

		baseByID := make(map[string]Hit, len(baseWatchRes.Hits))
		for _, h := range baseWatchRes.Hits {
			baseByID[h.WatchID] = h
		}
		candByID := make(map[string]Hit, len(candWatchRes.Hits))
		for _, h := range candWatchRes.Hits {
			candByID[h.WatchID] = h
		}

		// Diff actual coalesced cards, not the number of opt-ins. Removing
		// a matching veto also counts when it only stopped matching this case.
		before := summaryChannels(baseWatchRes.Hits)
		after := summaryChannels(candWatchRes.Hits)
		for channel, allowed := range after {
			if allowed && !before[channel] {
				rep.SummaryExposureChanged++
				hasNewSummary = true
			}
		}
		for channel, allowed := range before {
			if allowed && !after[channel] {
				rep.SummaryExposureChanged++
			}
		}
		for _, ch := range candWatchRes.Hits {
			bh, existed := baseByID[ch.WatchID]
			if !existed {
				diffCase.Added = append(diffCase.Added, ch)
				diffCase.Changed = true
				rep.AlertsAdded++
				if len(ch.Notify) > 0 {
					hasNewExternal = true
					rep.ChannelsChanged++
				}
				continue
			}
			sevDiff := bh.Severity != ch.Severity
			chanDiff := !equalNotifyTargets(bh.Notify, ch.Notify)
			if sevDiff || chanDiff || bh.Stage != ch.Stage {
				mod := ModifiedHit{
					WatchID:        ch.WatchID,
					WatchName:      ch.WatchName,
					BeforeSeverity: bh.Severity,
					AfterSeverity:  ch.Severity,
					BeforeNotify:   bh.Notify,
					AfterNotify:    ch.Notify,
				}
				if sevDiff {
					rep.SeverityChanged++
				}
				if chanDiff {
					rep.ChannelsChanged++
					prevMap := map[string]bool{}
					for _, t := range bh.Notify {
						prevMap[t.Channel] = t.IncludeSummary
					}
					for _, t := range ch.Notify {
						prevSum, had := prevMap[t.Channel]
						if !had {
							mod.ExternalChannelAdded = true
							hasNewExternal = true
						}
						if t.IncludeSummary && (!had || !prevSum) && after[t.Channel] && !before[t.Channel] {
							mod.SummaryExposureAdded = true
						}
					}
				}
				diffCase.Modified = append(diffCase.Modified, mod)
				diffCase.Changed = true
			}
		}

		for _, bh := range baseWatchRes.Hits {
			if _, still := candByID[bh.WatchID]; !still {
				diffCase.Removed = append(diffCase.Removed, bh)
				diffCase.Changed = true
				rep.AlertsRemoved++
				if len(bh.Notify) > 0 {
					rep.ChannelsChanged++
				}
			}
		}

		if len(candWatchRes.Errors) > 0 {
			diffCase.Changed = true
		}
		rep.Cases = append(rep.Cases, diffCase)
	}

	if len(rep.SkippedSamples) == 0 {
		rep.SkippedSamples = nil
	}
	if rep.BusinessDecisionsChanged > 0 {
		rep.Findings = append(rep.Findings, FindingInterference)
	}
	if hasNewExternal {
		rep.Findings = append(rep.Findings, FindingNewExternalNotify)
	}
	if hasNewSummary {
		rep.Findings = append(rep.Findings, FindingSummaryExposed)
	}
	if rep.EvaluationErrors > 0 {
		rep.Findings = append(rep.Findings, FindingEvalErrors)
	}
	if rep.ReplayedSamples == 0 {
		rep.Findings = append(rep.Findings, FindingNothingReplayed)
	} else if skippedTotal > rep.ReplayedSamples {
		rep.Findings = append(rep.Findings, FindingPartial)
	}

	hash, err := computeReportHash(rep)
	if err != nil {
		return ReplayReport{}, err
	}
	rep.ReportHash = hash
	return rep, nil
}

func computeReportHash(r ReplayReport) (string, error) {
	cp := r
	cp.ReportHash = ""
	raw, err := envelope.CanonicalJSON(cp)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Historical samples can carry a bounded sequence of observed states. Use
// the same first-match semantics as the transaction journal. Uploaded cases
// without an event history still represent submission only.
func replayEvents(ctx context.Context, eng *Engine, in EvaluationInput, events []ReplayEvent) Result {
	if len(events) == 0 {
		return eng.Evaluate(ctx, in)
	}
	var out Result
	seen := map[string]bool{}
	for _, ev := range events {
		in.Stage, in.State = ev.Stage, ev.State
		r := eng.Evaluate(ctx, in)
		out.Errors = append(out.Errors, r.Errors...)
		for _, hit := range r.Hits {
			if !seen[hit.WatchID] {
				out.Hits = append(out.Hits, hit)
				seen[hit.WatchID] = true
			}
		}
	}
	return out
}
func toWatchInput(p policy.EvaluationInput, res policy.Result) EvaluationInput {
	seen := false
	if p.IdempotencyKeySeen != nil {
		seen = *p.IdempotencyKeySeen
	}
	return EvaluationInput{
		Envelope:           p.Envelope,
		Facts:              p.Facts,
		FactsAvailable:     p.Facts != nil,
		Counters:           p.Counters,
		IdempotencyKeySeen: seen,
		Usage:              p.Usage,
		Inspection:         res.Inspection,
	}
}

func clonePolicyInput(in policy.EvaluationInput) policy.EvaluationInput {
	cp := in
	cp.Envelope.Action.Arguments = slices.Clone(in.Envelope.Action.Arguments)
	cp.Envelope.Action.EvidenceRefs = slices.Clone(in.Envelope.Action.EvidenceRefs)
	if in.Facts != nil {
		raw, err := json.Marshal(in.Facts)
		if err == nil {
			// Use the ingress decoder: json.Unmarshal into any silently
			// rounds integer business facts above 2^53 to float64.
			if value, err := envelope.NormalizeJSON(raw); err == nil {
				cp.Facts = value.(map[string]any)
			}
		}
	}
	if in.Counters != nil {
		cp.Counters = maps.Clone(in.Counters)
	}
	if in.Usage != nil {
		cp.Usage = maps.Clone(in.Usage)
	}
	if in.IdempotencyKeySeen != nil {
		v := *in.IdempotencyKeySeen
		cp.IdempotencyKeySeen = &v
	}
	return cp
}

func compareBusinessResult(a, b policy.Result) string {
	switch {
	case a.Decision != b.Decision:
		return "decision changed from " + string(a.Decision) + " to " + string(b.Decision)
	case a.Reason != b.Reason:
		return "reason_code changed from " + a.Reason + " to " + b.Reason
	case a.PolicyVersion != b.PolicyVersion:
		return "policy_version changed"
	case !slices.Equal(a.ApprovalRoutes, b.ApprovalRoutes):
		return "approval_routes changed"
	case !maps.Equal(a.SelfApprovalDisallowed, b.SelfApprovalDisallowed):
		return "self_approval_disallowed changed"
	case !slices.Equal(a.NotifyChannels, b.NotifyChannels):
		return "policy notify_channels changed"
	default:
		return ""
	}
}

func equalNotifyTargets(a, b []NotifyTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Summary permission is the intersection of all hits targeting each card.
func summaryChannels(hits []Hit) map[string]bool {
	channels := make(map[string]bool)
	for _, h := range hits {
		for _, target := range h.Notify {
			key := string(h.Stage) + "\x00" + target.Channel
			prev, seen := channels[key]
			channels[key] = (!seen || prev) && target.IncludeSummary
		}
	}
	return channels
}
