package control

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/tenancy"
)

// TimeBucket is the width of one point of a trend.
type TimeBucket string

const (
	BucketHour TimeBucket = "hour"
	BucketDay  TimeBucket = "day"
)

// A window of more buckets than this is refused: the answer would be too big
// to draw and too slow to compute.
const (
	MaxHourlyBuckets = 744
	MaxDailyBuckets  = 366
)

// DefaultAnalyticsSpan is how far back a window reaches when the request names
// neither end.
const DefaultAnalyticsSpan = 24 * time.Hour

// OverviewTopCount is how many hooks and algorithms the overview names.
const OverviewTopCount = 10

// Width is the bucket's length. Buckets are aligned to the UTC epoch, so an
// hour starts on the hour and a day at midnight UTC.
func (b TimeBucket) Width() time.Duration {
	if b == BucketDay {
		return 24 * time.Hour
	}
	return time.Hour
}

func (b TimeBucket) maxBuckets() int {
	if b == BucketDay {
		return MaxDailyBuckets
	}
	return MaxHourlyBuckets
}

// AnalyticsWindow is the half-open interval [From, To) in UTC. For a bucketed
// window both ends sit on bucket boundaries.
type AnalyticsWindow struct {
	From   time.Time
	To     time.Time
	Bucket TimeBucket
}

// Contains reports whether instant falls in [From, To).
func (w AnalyticsWindow) Contains(instant time.Time) bool {
	return !instant.Before(w.From) && instant.Before(w.To)
}

// Previous is the window of the same length that ends where this one starts.
func (w AnalyticsWindow) Previous() AnalyticsWindow {
	span := w.To.Sub(w.From)
	return AnalyticsWindow{From: w.From.Add(-span), To: w.From, Bucket: w.Bucket}
}

// Buckets is how many buckets the window holds.
func (w AnalyticsWindow) Buckets() int {
	return int(w.To.Sub(w.From) / w.Bucket.Width())
}

// ResolveOverviewWindow turns the request's optional range into an aligned
// window: it defaults to the last 24 hours by hour, floors from and ceils to
// the bucket, and refuses an empty or too wide range.
func ResolveOverviewWindow(from, to *time.Time, bucket TimeBucket, now time.Time) (AnalyticsWindow, error) {
	switch bucket {
	case "":
		bucket = BucketHour
	case BucketHour, BucketDay:
	default:
		return AnalyticsWindow{}, InvalidField("/bucket", FieldInvalidFormat, "must be hour or day")
	}
	end, start, err := resolveRange(from, to, now)
	if err != nil {
		return AnalyticsWindow{}, err
	}
	width := bucket.Width()
	window := AnalyticsWindow{From: start.Truncate(width), To: end.Truncate(width), Bucket: bucket}
	if window.To.Before(end) {
		window.To = window.To.Add(width)
	}
	if window.Buckets() > bucket.maxBuckets() {
		return AnalyticsWindow{}, InvalidField("/from", FieldOutOfRange,
			fmt.Sprintf("spans %d %s buckets; at most %d are served", window.Buckets(), bucket, bucket.maxBuckets()))
	}
	return window, nil
}

// ResolveObservabilityWindow is the unbucketed range of the observability
// report: the last 24 hours unless the request says otherwise.
func ResolveObservabilityWindow(from, to *time.Time, now time.Time) (AnalyticsWindow, error) {
	end, start, err := resolveRange(from, to, now)
	if err != nil {
		return AnalyticsWindow{}, err
	}
	return AnalyticsWindow{From: start, To: end}, nil
}

func resolveRange(from, to *time.Time, now time.Time) (end, start time.Time, err error) {
	end = now.UTC()
	if to != nil {
		end = to.UTC()
	}
	start = end.Add(-DefaultAnalyticsSpan)
	if from != nil {
		start = from.UTC()
	}
	if !end.After(start) {
		return time.Time{}, time.Time{}, InvalidField("/to", FieldOutOfRange, "must be after from")
	}
	return end, start, nil
}

// AttackCounts splits attacks by what the agent did about them. Unknown holds
// attacks whose action is missing or not one the control plane knows.
type AttackCounts struct {
	Total   int
	Blocked int
	Logged  int
	Unknown int
}

// Add counts n attacks whose reported action is action.
func (c *AttackCounts) Add(action string, n int) {
	c.Total += n
	switch AttackActionClass(action) {
	case "blocked":
		c.Blocked += n
	case "logged":
		c.Logged += n
	default:
		c.Unknown += n
	}
}

// actionClasses maps each spelling of an agent's action to its class.
var actionClasses = map[string]string{
	"block": "blocked", "blocked": "blocked",
	"log": "logged", "logged": "logged",
}

// AttackActionClass folds the action an agent reports into blocked, logged or
// unknown, ignoring ASCII case and padding.
func AttackActionClass(action string) string {
	if class, ok := actionClasses[asciiLowerTrim(action)]; ok {
		return class
	}
	return "unknown"
}

// AttackAction reads the action out of an attack's attributes.
func AttackAction(attributes map[string]any) string {
	return stringAttribute(attributes, "action")
}

// TrendPoint is one bucket of the attack trend. Total includes attacks whose
// action is unknown.
type TrendPoint struct {
	BucketStart time.Time
	Total       int
	Blocked     int
	Logged      int
}

// SeverityCounts counts events per severity. Unknown holds every severity the
// control plane does not rank.
type SeverityCounts struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
	Unknown  int
}

// Add counts n events of the given severity, in any spelling the API accepts.
func (c *SeverityCounts) Add(severity string, n int) {
	switch NormalizeEventSeverity(severity) {
	case "critical":
		c.Critical += n
	case "high":
		c.High += n
	case "medium":
		c.Medium += n
	case "low":
		c.Low += n
	case "info":
		c.Info += n
	default:
		c.Unknown += n
	}
}

// severityClasses maps each spelling of an event severity to the class the API
// reports (the EventSeverity schema in openapi.yaml). Historical rows keep the
// spelling their agent sent, so reads normalize.
var severityClasses = map[string]string{
	"critical": "critical", "fatal": "critical",
	"high": "high", "error": "high",
	"medium": "medium", "warning": "medium", "warn": "medium",
	"low": "low", "notice": "low",
	"info": "info", "debug": "info",
}

// NormalizeEventSeverity returns critical, high, medium, low, info or unknown
// for any spelling of an event severity, ignoring ASCII case and padding.
func NormalizeEventSeverity(severity string) string {
	if class, ok := severityClasses[asciiLowerTrim(severity)]; ok {
		return class
	}
	return "unknown"
}

// Spelling is one recognized spelling of a value and the class it belongs to.
type Spelling struct {
	Name  string
	Class string
}

// SeveritySpellings, ActionSpellings and AlgorithmSpellings list what the
// functions above recognize, so a store that classifies in SQL reads the same
// tables the memory store does and the two cannot drift. Names are lowercase;
// anything unlisted is unknown (or, for algorithms, its own lowercase name).
func SeveritySpellings() []Spelling  { return spellingsOf(severityClasses) }
func ActionSpellings() []Spelling    { return spellingsOf(actionClasses) }
func AlgorithmSpellings() []Spelling { return spellingsOf(canonicalAlgorithmByLower) }

func spellingsOf(classes map[string]string) []Spelling {
	spellings := make([]Spelling, 0, len(classes))
	for name, class := range classes {
		spellings = append(spellings, Spelling{Name: name, Class: class})
	}
	slices.SortFunc(spellings, func(a, b Spelling) int { return strings.Compare(a.Name, b.Name) })
	return spellings
}

// KeyCount is one entry of a ranking.
type KeyCount struct {
	Key   string
	Count int
}

// Overview is the attack picture of one window and of the equal-length window
// before it.
type Overview struct {
	Window             AnalyticsWindow
	Attacks            AttackCounts
	PreviousAttacks    AttackCounts
	AttackTrend        []TrendPoint
	AttacksBySeverity  SeverityCounts
	AttacksByHook      []KeyCount
	AttacksByAlgorithm []KeyCount
	Errors             int
}

// OverviewQuery asks for the overview of Window in the caller's scope,
// narrowed to an application and one of its environments.
type OverviewQuery struct {
	tenancy.Scope
	ApplicationID string
	EnvironmentID string
	Window        AnalyticsWindow
}

// OverviewTally folds counted events into an Overview. Both stores feed it, so
// what counts as blocked, which severities exist and how rankings merge and
// break ties is decided once. Counts outside the window and its predecessor are
// ignored.
type OverviewTally struct {
	window    AnalyticsWindow
	previous  AnalyticsWindow
	overview  Overview
	hooks     map[string]int
	algorithm map[string]int
}

func NewOverviewTally(window AnalyticsWindow) *OverviewTally {
	t := &OverviewTally{window: window, previous: window.Previous(), hooks: map[string]int{}, algorithm: map[string]int{}}
	t.overview.Window = window
	width := window.Bucket.Width()
	t.overview.AttackTrend = make([]TrendPoint, window.Buckets())
	for i := range t.overview.AttackTrend {
		t.overview.AttackTrend[i].BucketStart = window.From.Add(time.Duration(i) * width)
	}
	return t
}

// AddAttack counts n attacks with the given action at an instant. Attacks in
// the window also land in its trend; attacks in the window before count only
// in PreviousAttacks.
func (t *OverviewTally) AddAttack(at time.Time, action string, n int) {
	switch {
	case t.window.Contains(at):
		t.overview.Attacks.Add(action, n)
		point := &t.overview.AttackTrend[int(at.Sub(t.window.From)/t.window.Bucket.Width())]
		point.Total += n
		switch AttackActionClass(action) {
		case "blocked":
			point.Blocked += n
		case "logged":
			point.Logged += n
		}
	case t.previous.Contains(at):
		t.overview.PreviousAttacks.Add(action, n)
	}
}

// AddSeverity, AddHook and AddAlgorithm count attacks of the window itself.
func (t *OverviewTally) AddSeverity(severity string, n int) {
	t.overview.AttacksBySeverity.Add(severity, n)
}

// AddHook counts attacks per hook; hooks differing in case or padding are one.
func (t *OverviewTally) AddHook(hook string, n int) {
	if hook = asciiLowerTrim(hook); hook != "" {
		t.hooks[hook] += n
	}
}

// AddAlgorithm counts attacks per detection algorithm, merging aliases of the
// same rule.
func (t *OverviewTally) AddAlgorithm(algorithm string, n int) {
	if algorithm = CanonicalAlgorithm(algorithm); algorithm != "" {
		t.algorithm[algorithm] += n
	}
}

func (t *OverviewTally) AddErrors(n int) { t.overview.Errors += n }

func (t *OverviewTally) Overview() Overview {
	t.overview.AttacksByHook = topKeyCounts(t.hooks, OverviewTopCount)
	t.overview.AttacksByAlgorithm = topKeyCounts(t.algorithm, OverviewTopCount)
	return t.overview
}

// topKeyCounts ranks counts, most first and by key among equals, and keeps the
// first limit. The result is never nil.
func topKeyCounts(counts map[string]int, limit int) []KeyCount {
	ranked := make([]KeyCount, 0, len(counts))
	for key, count := range counts {
		if count > 0 {
			ranked = append(ranked, KeyCount{Key: key, Count: count})
		}
	}
	slices.SortFunc(ranked, func(a, b KeyCount) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return ranked
}

// EventTotals are the headline counts of the metrics endpoint: every event that
// is not purged, in scope, whatever its age.
type EventTotals struct {
	ApplicationCount int
	ByType           map[string]int
	BySeverity       map[string]int
}

// Dataset is one source of the observability report. Available is false when
// its storage is not configured or its read failed, which differs from a
// source that holds no samples.
type Dataset[T any] struct {
	Available bool
	Items     []T
}

// ObservabilityQuery asks for runtime cost in the caller's scope. A zero From
// or To leaves that end of the range open.
type ObservabilityQuery struct {
	tenancy.Scope
	ApplicationID string
	EnvironmentID string
	From          time.Time
	To            time.Time
}

// ObservabilityReport is the runtime cost of protection. Every dataset is
// non-nil and, when unavailable, empty.
type ObservabilityReport struct {
	RuleOverhead      Dataset[RuleOverhead]
	DetectionLatency  Dataset[HookLatency]
	AgentOverhead     Dataset[AgentOverhead]
	PolicyPerformance Dataset[PolicyPerformance]
	// MaxAgentCPUOverheadPCT is the highest average CPU overhead of any agent,
	// kept outside the datasets so truncating a list cannot hide it.
	MaxAgentCPUOverheadPCT *float64
}

// NewObservabilityReport is a report whose datasets are all unavailable.
func NewObservabilityReport() ObservabilityReport {
	return ObservabilityReport{
		RuleOverhead:      Dataset[RuleOverhead]{Items: []RuleOverhead{}},
		DetectionLatency:  Dataset[HookLatency]{Items: []HookLatency{}},
		AgentOverhead:     Dataset[AgentOverhead]{Items: []AgentOverhead{}},
		PolicyPerformance: Dataset[PolicyPerformance]{Items: []PolicyPerformance{}},
	}
}

// RuleOverhead is the cost of one detection algorithm on one hook. Shipped
// daemons attribute no samples to a policy, so the policy members are usually
// empty.
type RuleOverhead struct {
	Hook             string
	Algorithm        string
	PolicyID         string
	PolicyName       string
	PolicyVersion    int
	Executions       int
	Blocked          int
	AverageLatencyUS float64
	MaxLatencyUS     int
}

// HookLatency is the detection latency of one hook, from events that carry
// latency_us.
type HookLatency struct {
	Hook             string
	Samples          int
	AverageLatencyUS float64
	P50LatencyUS     int
	P95LatencyUS     int
	MaxLatencyUS     int
}

type AgentOverhead struct {
	AgentID             string
	Samples             int
	CPUOverheadPCT      float64
	MemoryOverheadBytes int64
	HookLatencyP95US    int
	RuleEvalP95US       int
}

type PolicyPerformance struct {
	PolicyID         string
	PolicyVersion    int
	Samples          int
	CPUOverheadPCT   float64
	HookLatencyP95US int
	RuleEvalP95US    int
}

// FleetHealth counts the agents that are not ignored.
type FleetHealth struct {
	Total    int
	Online   int
	Offline  int
	Outdated int
	// Drift counts agents whose installed policy differs from the one they
	// were given, or whose daemon could not write it.
	Drift int
}

// SummarizeFleet counts agents (as ListAgents returns them, with derived
// status) against the minimum agent version. An agent is outdated only when
// both versions parse.
func SummarizeFleet(agents []Agent, minimumVersion string) FleetHealth {
	minimum, haveMinimum := parseAgentVersion(minimumVersion)
	var fleet FleetHealth
	for _, agent := range agents {
		if !agent.IgnoredAt.IsZero() {
			continue
		}
		fleet.Total++
		if agent.Status == "online" {
			fleet.Online++
		} else {
			fleet.Offline++
		}
		if version, ok := parseAgentVersion(agent.Version); ok && haveMinimum && slices.Compare(version[:], minimum[:]) < 0 {
			fleet.Outdated++
		}
		if agentPolicyDrifts(agent) {
			fleet.Drift++
		}
	}
	return fleet
}

func agentPolicyDrifts(agent Agent) bool {
	state := agent.RuntimeState
	if state == nil {
		return false
	}
	if state.ControlWriteRefused != nil && *state.ControlWriteRefused {
		return true
	}
	return agent.PolicyID != "" && state.InstalledPolicyID != "" &&
		(state.InstalledPolicyID != agent.PolicyID || state.InstalledPolicyVersion != agent.PolicyVersion)
}

// parseAgentVersion reads major.minor.patch, ignoring a leading v and any
// pre-release or build suffix.
func parseAgentVersion(raw string) ([3]int, bool) {
	raw = strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if cut := strings.IndexAny(raw, "-+"); cut >= 0 {
		raw = raw[:cut]
	}
	parts := strings.Split(raw, ".")
	var version [3]int
	if len(parts) != len(version) {
		return version, false
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return version, false
		}
		version[i] = n
	}
	return version, true
}
