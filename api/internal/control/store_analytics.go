package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// analyticsState is what the memory store keeps for analytics beyond its events.
type analyticsState struct {
	ruleOverhead []RuleOverheadSample
}

func (s *MemoryStore) RecordRuleOverhead(_ context.Context, samples []RuleOverheadSample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defaultBucket := s.now().UTC().Truncate(time.Minute)
	for _, sample := range samples {
		if sample.BucketStart.IsZero() {
			sample.BucketStart = defaultBucket
		}
		sample.BucketStart = sample.BucketStart.UTC()
		s.ruleOverhead = append(s.ruleOverhead, sample)
	}
	return nil
}

// Overview counts every event that is not purged, the recycle bin included.
func (s *MemoryStore) Overview(_ context.Context, query OverviewQuery) (Overview, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	tally := NewOverviewTally(query.Window)
	for _, event := range s.events {
		if !query.Scope.Matches(event.ApplicationID, query.ApplicationID) ||
			(query.EnvironmentID != "" && query.EnvironmentID != event.EnvironmentID) {
			continue
		}
		at := event.OccurredAt.UTC()
		switch event.Type {
		case "attack":
			tally.AddAttack(at, AttackAction(event.Attributes), 1)
			if query.Window.Contains(at) {
				tally.AddSeverity(event.Severity, 1)
				tally.AddHook(event.Hook, 1)
				tally.AddAlgorithm(event.Algorithm, 1)
			}
		case "error":
			if query.Window.Contains(at) {
				tally.AddErrors(1)
			}
		}
	}
	return tally.Overview(), nil
}

func (s *MemoryStore) EventTotals(_ context.Context, scope tenancy.Scope) (EventTotals, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	totals := EventTotals{ByType: map[string]int{}, BySeverity: map[string]int{}}
	for _, app := range s.applications {
		if scope.Allows(app.ID) {
			totals.ApplicationCount++
		}
	}
	for _, event := range s.events {
		if scope.Allows(event.ApplicationID) {
			totals.ByType[event.Type]++
			totals.BySeverity[event.Severity]++
		}
	}
	return totals, nil
}

func incrementIfPresent(target map[string]int, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	target[value]++
}

func stringAttribute(attributes map[string]any, key string) string {
	if attributes == nil {
		return ""
	}
	value, ok := attributes[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case fmt.Stringer:
		return strings.TrimSpace(typed.String())
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

// observabilityRows is how many rows each dataset keeps, most costly first.
const observabilityRows = 100

// Observability reports every dataset as available: the memory store is its
// own telemetry storage.
func (s *MemoryStore) Observability(_ context.Context, query ObservabilityQuery) (ObservabilityReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	report := NewObservabilityReport()
	report.RuleOverhead = Dataset[RuleOverhead]{Available: true, Items: s.ruleOverheadItems(query)}
	report.DetectionLatency.Available = true
	report.AgentOverhead.Available = true
	report.PolicyPerformance.Available = true

	hooks := map[string]*latencyAccumulator{}
	agents := map[string]*performanceAccumulator{}
	policies := map[string]*performanceAccumulator{}
	for _, event := range s.events {
		if !query.matches(event.ApplicationID, event.EnvironmentID, event.OccurredAt) {
			continue
		}
		if _, ok := event.Attributes["latency_us"]; ok {
			acc := hooks[event.Hook]
			if acc == nil {
				acc = &latencyAccumulator{}
				hooks[event.Hook] = acc
			}
			acc.add(intAttribute(event.Attributes, "latency_us"))
		}
		if event.Type != "performance" {
			continue
		}
		if event.AgentID != "" {
			acc := agents[event.AgentID]
			if acc == nil {
				acc = &performanceAccumulator{}
				agents[event.AgentID] = acc
			}
			acc.add(event)
		}
		if event.PolicyID != "" {
			key := fmt.Sprintf("%s:%d", event.PolicyID, event.PolicyVersion)
			acc := policies[key]
			if acc == nil {
				acc = &performanceAccumulator{policyID: event.PolicyID, policyVersion: event.PolicyVersion}
				policies[key] = acc
			}
			acc.add(event)
		}
	}
	for hook, acc := range hooks {
		report.DetectionLatency.Items = append(report.DetectionLatency.Items, HookLatency{
			Hook:             hook,
			Samples:          acc.count,
			AverageLatencyUS: acc.average(),
			P50LatencyUS:     acc.quantile(0.50),
			P95LatencyUS:     acc.quantile(0.95),
			MaxLatencyUS:     acc.max,
		})
	}
	var maxAgentCPU float64
	hasAgentCPU := false
	for agentID, acc := range agents {
		avgCPU := acc.averageCPU()
		if !hasAgentCPU || avgCPU > maxAgentCPU {
			maxAgentCPU = avgCPU
			hasAgentCPU = true
		}
		report.AgentOverhead.Items = append(report.AgentOverhead.Items, AgentOverhead{
			AgentID:             agentID,
			Samples:             acc.samples,
			CPUOverheadPCT:      avgCPU,
			MemoryOverheadBytes: acc.averageMemory(),
			HookLatencyP95US:    acc.hookLatency.max,
			RuleEvalP95US:       acc.ruleEval.max,
		})
	}
	if hasAgentCPU {
		report.MaxAgentCPUOverheadPCT = &maxAgentCPU
	}
	for _, acc := range policies {
		report.PolicyPerformance.Items = append(report.PolicyPerformance.Items, PolicyPerformance{
			PolicyID:         acc.policyID,
			PolicyVersion:    acc.policyVersion,
			Samples:          acc.samples,
			CPUOverheadPCT:   acc.averageCPU(),
			HookLatencyP95US: acc.hookLatency.max,
			RuleEvalP95US:    acc.ruleEval.max,
		})
	}
	latency := report.DetectionLatency.Items
	sort.Slice(latency, func(i, j int) bool {
		if latency[i].P95LatencyUS != latency[j].P95LatencyUS {
			return latency[i].P95LatencyUS > latency[j].P95LatencyUS
		}
		return latency[i].Hook < latency[j].Hook
	})
	agentRows := report.AgentOverhead.Items
	sort.Slice(agentRows, func(i, j int) bool {
		if agentRows[i].HookLatencyP95US != agentRows[j].HookLatencyP95US {
			return agentRows[i].HookLatencyP95US > agentRows[j].HookLatencyP95US
		}
		return agentRows[i].AgentID < agentRows[j].AgentID
	})
	policyRows := report.PolicyPerformance.Items
	sort.Slice(policyRows, func(i, j int) bool {
		if policyRows[i].HookLatencyP95US != policyRows[j].HookLatencyP95US {
			return policyRows[i].HookLatencyP95US > policyRows[j].HookLatencyP95US
		}
		if policyRows[i].PolicyID != policyRows[j].PolicyID {
			return policyRows[i].PolicyID < policyRows[j].PolicyID
		}
		return policyRows[i].PolicyVersion < policyRows[j].PolicyVersion
	})
	report.DetectionLatency.Items = truncateRows(latency)
	report.AgentOverhead.Items = truncateRows(agentRows)
	report.PolicyPerformance.Items = truncateRows(policyRows)
	return report, nil
}

func truncateRows[T any](rows []T) []T {
	if len(rows) > observabilityRows {
		return rows[:observabilityRows]
	}
	return rows
}

// ruleOverheadItems sums the samples of the query per algorithm, hook and
// policy attribution, as the ClickHouse rollups do.
func (s *MemoryStore) ruleOverheadItems(query ObservabilityQuery) []RuleOverhead {
	type key struct {
		policyID, ruleID, hook string
		policyVersion          uint32
	}
	type sum struct{ executions, blocked, totalNS, maxNS uint64 }
	sums := map[key]*sum{}
	for _, sample := range s.ruleOverhead {
		if !query.matches(sample.ApplicationID, sample.EnvironmentID, sample.BucketStart) {
			continue
		}
		k := key{sample.PolicyID, sample.RuleID, sample.Hook, sample.PolicyVersion}
		total := sums[k]
		if total == nil {
			total = &sum{}
			sums[k] = total
		}
		total.executions += sample.Executions
		total.blocked += sample.Blocked
		total.totalNS += sample.TotalNS
		total.maxNS = max(total.maxNS, sample.MaxNS)
	}
	items := make([]RuleOverhead, 0, len(sums))
	for k, total := range sums {
		item := RuleOverhead{
			Hook:          k.hook,
			Algorithm:     k.ruleID,
			PolicyID:      k.policyID,
			PolicyVersion: int(k.policyVersion),
			Executions:    int(total.executions),
			Blocked:       int(total.blocked),
			MaxLatencyUS:  int(total.maxNS / 1000),
		}
		if total.executions > 0 {
			item.AverageLatencyUS = float64(total.totalNS) / float64(total.executions) / 1000
		}
		if policy, ok := s.policies[k.policyID]; ok && k.policyID != "" && (policy.ApplicationID == "" || query.Scope.Allows(policy.ApplicationID)) {
			item.PolicyName = policy.Name
		}
		items = append(items, item)
	}
	sortRuleOverhead(items)
	return truncateRows(items)
}

// sortRuleOverhead puts the costliest rule first.
func sortRuleOverhead(items []RuleOverhead) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		switch {
		case a.AverageLatencyUS != b.AverageLatencyUS:
			return a.AverageLatencyUS > b.AverageLatencyUS
		case a.MaxLatencyUS != b.MaxLatencyUS:
			return a.MaxLatencyUS > b.MaxLatencyUS
		case a.Algorithm != b.Algorithm:
			return a.Algorithm < b.Algorithm
		case a.Hook != b.Hook:
			return a.Hook < b.Hook
		case a.PolicyID != b.PolicyID:
			return a.PolicyID < b.PolicyID
		}
		return a.PolicyVersion < b.PolicyVersion
	})
}

// matches reports whether a record of the given application, environment and
// time belongs to the query. Times compare at millisecond precision, which is
// what the ClickHouse tables hold, so both stores cut a window at the same place.
func (q ObservabilityQuery) matches(applicationID, environmentID string, at time.Time) bool {
	if !q.Scope.Matches(applicationID, q.ApplicationID) || (q.EnvironmentID != "" && q.EnvironmentID != environmentID) {
		return false
	}
	at = at.Truncate(time.Millisecond)
	return (q.From.IsZero() || !at.Before(q.From.Truncate(time.Millisecond))) && (q.To.IsZero() || at.Before(q.To.Truncate(time.Millisecond)))
}

type latencyAccumulator struct {
	count  int
	total  int
	max    int
	values []int
}

func (a *latencyAccumulator) add(value int) {
	if value < 0 {
		value = 0
	}
	a.count++
	a.total += value
	if value > a.max {
		a.max = value
	}
	a.values = append(a.values, value)
}

func (a *latencyAccumulator) average() float64 {
	if a.count == 0 {
		return 0
	}
	return float64(a.total) / float64(a.count)
}

// quantile follows ClickHouse's quantile(), which is exact up to 8192 samples:
// it interpolates linearly between the two samples around position
// level*(n-1) and the caller truncates to an integer. Keeping the arithmetic
// identical keeps the stores' answers identical; the explicit conversions stop
// the compiler from fusing the multiplications on platforms that could.
func (a *latencyAccumulator) quantile(level float64) int {
	n := len(a.values)
	if n == 0 {
		return 0
	}
	values := slices.Clone(a.values)
	slices.Sort(values)
	position := math.Max(0, math.Min(float64(n-1), level*float64(n-1)))
	left := int(position)
	if left+1 == n {
		return values[left]
	}
	leftWeight := float64(left+1) - position
	rightWeight := position - float64(left)
	return int(float64(float64(values[left])*leftWeight) + float64(float64(values[left+1])*rightWeight))
}

type performanceAccumulator struct {
	policyID      string
	policyVersion int
	samples       int
	cpuTotal      float64
	memoryTotal   int64
	hookLatency   latencyAccumulator
	ruleEval      latencyAccumulator
}

func (a *performanceAccumulator) add(event SecurityEvent) {
	a.samples++
	a.cpuTotal += floatAttribute(event.Attributes, "cpu_overhead_pct")
	a.memoryTotal += int64Attribute(event.Attributes, "memory_overhead_bytes")
	a.hookLatency.add(intAttribute(event.Attributes, "hook_latency_p95_us"))
	a.ruleEval.add(intAttribute(event.Attributes, "rule_eval_p95_us"))
}

func (a *performanceAccumulator) averageCPU() float64 {
	if a.samples == 0 {
		return 0
	}
	return a.cpuTotal / float64(a.samples)
}

func (a *performanceAccumulator) averageMemory() int64 {
	if a.samples == 0 {
		return 0
	}
	return a.memoryTotal / int64(a.samples)
}

func intAttribute(attributes map[string]any, key string) int {
	value := int64Attribute(attributes, key)
	// Observability metrics are portable 32-bit values. Keeping the explicit
	// bounds here avoids architecture-dependent narrowing from int64 to int.
	if value > 2147483647 {
		return 2147483647
	}
	if value < -2147483648 {
		return -2147483648
	}
	return int(value)
}

func int64Attribute(attributes map[string]any, key string) int64 {
	switch value := attributes[key].(type) {
	case int:
		return int64(value)
	case int64:
		return value
	case float64:
		return int64(value)
	case float32:
		return int64(value)
	case json.Number:
		parsed, err := strconv.ParseInt(string(value), 10, 64)
		if err != nil {
			return 0
		}
		return parsed
	default:
		return 0
	}
}

func floatAttribute(attributes map[string]any, key string) float64 {
	switch value := attributes[key].(type) {
	case float64:
		return value
	case float32:
		return float64(value)
	case int:
		return float64(value)
	case int64:
		return float64(value)
	case json.Number:
		parsed, _ := strconv.ParseFloat(string(value), 64)
		return parsed
	default:
		return 0
	}
}
