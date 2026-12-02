package control

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *MemoryStore) RecordRuleOverhead(_ context.Context, _ []RuleOverheadSample) error {
	// MemoryStore has no ClickHouse analytics backend; rule-overhead telemetry is a clean no-op.
	return nil
}

func (s *MemoryStore) Overview(_ context.Context, queries ...OverviewQuery) (Overview, error) {
	query := first(queries)
	s.mu.RLock()
	defer s.mu.RUnlock()
	overview := Overview{
		EventsByType:       map[string]int{},
		EventsBySeverity:   map[string]int{},
		AttacksByHook:      map[string]int{},
		AttacksByAlgorithm: map[string]int{},
		AttacksByUserAgent: map[string]int{},
	}
	for _, app := range s.applications {
		if query.ApplicationID != "" && app.ID != query.ApplicationID {
			continue
		}
		overview.ApplicationCount++
	}
	now := s.now().UTC()
	for _, agent := range s.agents {
		if !overviewAgentMatches(agent, query) {
			continue
		}
		overview.AgentCount++
		if EffectiveAgentStatus(agent.Status, agent.LastSeenAt, now, s.agentOfflineTTL) == "online" {
			overview.OnlineAgents++
		}
	}
	attackBuckets := map[time.Time]int{}
	for _, event := range s.events {
		if event.DeletedAt != nil {
			continue
		}
		if !overviewEventMatches(event, query) {
			continue
		}
		overview.EventCount++
		overview.EventsByType[event.Type]++
		overview.EventsBySeverity[event.Severity]++
		switch event.Type {
		case "attack":
			bucket := dayBucket(event.OccurredAt)
			attackBuckets[bucket]++
			incrementIfPresent(overview.AttacksByHook, event.Hook)
			incrementIfPresent(overview.AttacksByAlgorithm, event.Algorithm)
			overview.AttacksByUserAgent[userAgentFromAttributes(event.Attributes)]++
		case "crash":
			overview.CrashCount++
		}
	}
	overview.AttackTrend = trendPointsFromBuckets(attackBuckets)
	return overview, nil
}

func dayBucket(value time.Time) time.Time {
	value = value.UTC()
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
}

func trendPointsFromBuckets(buckets map[time.Time]int) []TrendPoint {
	points := make([]TrendPoint, 0, len(buckets))
	for bucket, count := range buckets {
		points = append(points, TrendPoint{BucketStart: bucket, Count: count})
	}
	sort.Slice(points, func(i, j int) bool {
		return points[i].BucketStart.Before(points[j].BucketStart)
	})
	return points
}

func incrementIfPresent(target map[string]int, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	target[value]++
}

func NormalizeOverviewQuery(query OverviewQuery) OverviewQuery {
	query.ApplicationID = strings.TrimSpace(query.ApplicationID)
	query.EnvironmentID = strings.TrimSpace(query.EnvironmentID)
	return query
}

func overviewAgentMatches(agent Agent, query OverviewQuery) bool {
	if query.ApplicationID != "" && agent.ApplicationID != query.ApplicationID {
		return false
	}
	if query.EnvironmentID != "" && agent.EnvironmentID != query.EnvironmentID {
		return false
	}
	return true
}

func overviewEventMatches(event SecurityEvent, query OverviewQuery) bool {
	if query.ApplicationID != "" && event.ApplicationID != query.ApplicationID {
		return false
	}
	if query.EnvironmentID != "" && event.EnvironmentID != query.EnvironmentID {
		return false
	}
	return true
}

func userAgentFromAttributes(attributes map[string]any) string {
	for _, key := range []string{"user_agent", "userAgent", "User-Agent", "user-agent"} {
		if value := stringAttribute(attributes, key); value != "" {
			return value
		}
	}
	for _, key := range []string{"request", "headers"} {
		if nested, ok := attributes[key].(map[string]any); ok {
			if value := userAgentFromAttributes(nested); value != "" && value != "unknown" {
				return value
			}
		}
	}
	return "unknown"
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

func (s *MemoryStore) Observability(_ context.Context, query ObservabilityQuery) (ObservabilityReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	report := ObservabilityReport{
		RuleOverhead:      []RuleOverhead{},
		HookLatency:       []HookLatency{},
		AgentOverhead:     []AgentOverhead{},
		PolicyPerformance: []PolicyPerformance{},
	}
	hooks := map[string]*latencyAccumulator{}
	agents := map[string]*performanceAccumulator{}
	policies := map[string]*performanceAccumulator{}
	for _, event := range s.events {
		if event.DeletedAt != nil || !observabilityEventMatches(event, query) {
			continue
		}
		if event.Hook != "" {
			latency := intAttribute(event.Attributes, "latency_us")
			acc := hooks[event.Hook]
			if acc == nil {
				acc = &latencyAccumulator{}
				hooks[event.Hook] = acc
			}
			acc.add(latency)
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
		report.HookLatency = append(report.HookLatency, HookLatency{
			Hook:             hook,
			Calls:            acc.count,
			AverageLatencyUS: acc.average(),
			P50LatencyUS:     acc.p50(),
			P95LatencyUS:     acc.p95(),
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
		report.AgentOverhead = append(report.AgentOverhead, AgentOverhead{
			AgentID:             agentID,
			Samples:             acc.samples,
			CPUOverheadPCT:      avgCPU,
			MemoryOverheadBytes: acc.averageMemory(),
			HookLatencyP95US:    acc.hookLatency.p95(),
			RuleEvalP95US:       acc.ruleEval.p95(),
		})
	}
	if hasAgentCPU {
		report.MaxAgentCPUOverheadPCT = &maxAgentCPU
	}
	for _, acc := range policies {
		report.PolicyPerformance = append(report.PolicyPerformance, PolicyPerformance{
			PolicyID:         acc.policyID,
			PolicyVersion:    acc.policyVersion,
			Samples:          acc.samples,
			CPUOverheadPCT:   acc.averageCPU(),
			HookLatencyP95US: acc.hookLatency.p95(),
			RuleEvalP95US:    acc.ruleEval.p95(),
		})
	}
	sort.Slice(report.HookLatency, func(i, j int) bool { return report.HookLatency[i].P95LatencyUS > report.HookLatency[j].P95LatencyUS })
	sort.Slice(report.AgentOverhead, func(i, j int) bool {
		return report.AgentOverhead[i].HookLatencyP95US > report.AgentOverhead[j].HookLatencyP95US
	})
	sort.Slice(report.PolicyPerformance, func(i, j int) bool {
		return report.PolicyPerformance[i].HookLatencyP95US > report.PolicyPerformance[j].HookLatencyP95US
	})
	return report, nil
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

func (a *latencyAccumulator) p95() int {
	return a.quantile(0.95)
}

func (a *latencyAccumulator) p50() int {
	return a.quantile(0.50)
}

func (a *latencyAccumulator) quantile(q float64) int {
	if len(a.values) == 0 {
		return 0
	}
	values := append([]int(nil), a.values...)
	sort.Ints(values)
	index := int(float64(len(values)-1) * q)
	return values[index]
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

func observabilityEventMatches(event SecurityEvent, query ObservabilityQuery) bool {
	if query.ApplicationID != "" && event.ApplicationID != query.ApplicationID {
		return false
	}
	if query.PolicyID != "" && event.PolicyID != query.PolicyID {
		return false
	}
	return true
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
