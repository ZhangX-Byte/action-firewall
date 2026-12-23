package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/ports"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

func (a Actions) ClaimOutdated(ctx context.Context, in ports.OutdatedInput) ([]staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	if err := checkTool(in.ToolName); err != nil {
		return nil, err
	}
	var out []staging.Intent
	err := a.DB.InTx(ctx, func(tx Tx) (err error) {
		if out, err = tx.DueIntents(ctx, Due{Kind: Outdated, Now: utc(in.Now), ToolName: in.ToolName, Accepted: in.Accepted}, in.Limit); err != nil {
			return err
		}
		for i, it := range out {
			out[i].NextRunAt = timePtr(in.RetryAt)
			if err := tx.SetNextRun(ctx, it.TenantID, it.ActionID, utc(in.RetryAt)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (a Actions) ReevaluateIntent(ctx context.Context, in ports.ReevaluateInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	if err := errors.Join(checkFacts(in.Facts), checkVersion(in.NewVersion)); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.PendingApproval}, now: in.Now, expires: true, holds: holds(in.To, ""), fx: effects{fn: in.Effects},
		policy: &decidedBy{in.PolicySeq, in.NewVersion},
		apply: func(s step) (staging.Intent, error) {
			it := next(s.before, in.To, "", in.FailureReason, s.now)
			switch in.To {
			case staging.Approved:
				it = permit(s.before, in.PermitUntil, s.now)
				it.RequiredRoutes = nil
			case staging.PendingApproval:
				it.ApprovalRound = max(it.ApprovalRound, 1) + 1
				it.RequiredRoutes = in.RequiredRoutes
				startRound(&it, s.now)
			}
			it.PolicyVersion = in.NewVersion
			record(&it, in.Facts, in.Evaluation)
			return it, setRules(&it, in.ApprovalRules)
		}})
}

func (a Actions) RushReevaluation(ctx context.Context, tenantID, actionID, policyVersion string, now time.Time) error {
	if now.IsZero() {
		return invalid("a time is required")
	}
	return a.DB.InTx(ctx, func(tx Tx) error {
		it, err := tx.Intent(ctx, tenantID, actionID, true)
		if errors.Is(err, ports.ErrNotFound) {
			return nil
		}
		if err != nil || it.State != staging.PendingApproval || it.PolicyVersion != policyVersion {
			return err
		}
		return tx.SetNextRun(ctx, tenantID, actionID, utc(now))
	})
}

func (a Actions) ReturnClaim(ctx context.Context, in ports.ReturnClaimInput) (staging.Intent, error) {
	if err := in.Validate(); err != nil {
		return staging.Intent{}, err
	}
	return a.change(ctx, change{ref: in.Ref, from: []staging.State{staging.Rechecking}, now: in.Now, holds: true, fx: effects{fn: in.Effects},
		apply: func(s step) (staging.Intent, error) {
			it := next(s.before, staging.Approved, "", "", s.now)
			it.NextRunAt = timePtr(in.NextRunAt)
			it.ClaimCount = max(it.ClaimCount, 1) - 1
			return it, nil
		}})
}
