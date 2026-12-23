package loadgen

import (
	"fmt"
	"slices"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/demobackend"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

// maxProblems keeps a broken gateway from filling the screen.
const maxProblems = 50

// check compares what the downstream has seen with what the gateway says. limit is the
// most that one caller may have refunded.
func check(orders []*order, seen demobackend.Journal, limit int64) (problems []string) {
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	known := map[string]bool{}
	for _, o := range orders {
		known[o.order] = true
	}
	received, applied := map[string]int{}, map[string]int{}
	for _, e := range seen.Received {
		if received[e.TargetID]++; !known[e.TargetID] {
			report("%s was sent, but nobody has submitted it now", e.TargetID)
		}
	}
	for _, e := range seen.Applied {
		applied[e.TargetID]++
	}

	sums, executed := map[int]int64{}, 0
	for _, o := range orders {
		// The downstream refuses to repeat an effect, so being asked twice is the error.
		if n := received[o.order]; n > 1 {
			report("%s was sent %d times", o.order, n)
		}
		n := applied[o.order]
		if n > 1 {
			report("%s was applied %d times", o.order, n)
		}
		succeeded := 0
		for _, st := range o.states {
			if st == staging.Succeeded {
				succeeded++
			}
		}
		switch {
		case o.undecided():
			report("%s has no final state: %v", o.order, o.states)
		case succeeded != n:
			report("%s was applied %d times, but the gateway says %v", o.order, n, o.states)
		}
		if received[o.order] > 0 && o.approval && !o.approved {
			report("%s was sent without an approval", o.order)
		}
		sums[o.caller] += int64(n) * o.amount
		executed += n
	}
	for caller, sum := range sums {
		if sum > limit {
			report("%s refunded %d, more than the limit of %d", callerID(caller), sum, limit)
		}
	}
	if executed == 0 {
		report("nothing was executed, so nothing was shown")
	}
	slices.Sort(problems)
	if more := len(problems) - maxProblems; more > 0 {
		problems = append(problems[:maxProblems], fmt.Sprintf("and %d more", more))
	}
	return problems
}

// Latency holds percentiles of what clients have waited for.
type Latency struct {
	Count                   int
	P50, P90, P95, P99, Max time.Duration
}

func latencyOf(all []time.Duration) Latency {
	if len(all) == 0 {
		return Latency{}
	}
	slices.Sort(all)
	at := func(p int) time.Duration { return all[(p*len(all)+99)/100-1] }
	return Latency{Count: len(all), P50: at(50), P90: at(90), P95: at(95), P99: at(99), Max: all[len(all)-1]}
}

func (l Latency) String() string {
	ms := func(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000) }
	return fmt.Sprintf("p50 %s, p90 %s, p95 %s, p99 %s, max %s (%d)", ms(l.P50), ms(l.P90), ms(l.P95), ms(l.P99), ms(l.Max), l.Count)
}
