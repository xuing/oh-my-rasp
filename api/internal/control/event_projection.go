package control

import "math"

// ProjectedEvent is everything analytics may hold of an event: where and when
// it occurred, what reported it and the numbers it measured. It has no member
// for what an event says (message, attributes, stack traces), so analytics
// never holds event content, and a purge owes analytics nothing beyond the
// next rebuild of the event's month from Postgres, the record.
type ProjectedEvent struct {
	Type          string
	ApplicationID string
	EnvironmentID string
	AgentID       string
	PolicyID      string
	PolicyVersion int
	Hook          string
	OccurredAt    EventTime
	EventMeasures
}

// EventMeasures are the numbers analytics aggregates, read from an event's
// attributes. A measure the event did not report, or reported as anything but
// a number in its range, is nil: absent stays distinct from zero.
type EventMeasures struct {
	LatencyMicros        *uint64  // latency_us: detection latency inside the hook
	CPUOverheadPct       *float64 // cpu_overhead_pct
	MemoryOverheadBytes  *int64   // memory_overhead_bytes
	HookLatencyP95Micros *uint64  // hook_latency_p95_us
	RuleEvalP95Micros    *uint64  // rule_eval_p95_us
}

// eventMeasures is how each measure is read: the attribute that reports it
// and how its value is taken.
var eventMeasures = []struct {
	attribute string
	read      func(*EventMeasures, any)
}{
	{"latency_us", func(m *EventMeasures, v any) { m.LatencyMicros = naturalNumber(v) }},
	{"cpu_overhead_pct", func(m *EventMeasures, v any) { m.CPUOverheadPct = finiteNumber(v) }},
	{"memory_overhead_bytes", func(m *EventMeasures, v any) { m.MemoryOverheadBytes = integerNumber(v) }},
	{"hook_latency_p95_us", func(m *EventMeasures, v any) { m.HookLatencyP95Micros = naturalNumber(v) }},
	{"rule_eval_p95_us", func(m *EventMeasures, v any) { m.RuleEvalP95Micros = naturalNumber(v) }},
}

// EventMeasureAttributes are the attributes measures are read from: all a
// projection needs of an event's attributes.
func EventMeasureAttributes() []string {
	names := make([]string, len(eventMeasures))
	for i, measure := range eventMeasures {
		names[i] = measure.attribute
	}
	return names
}

// EventMeasuresOf reads the measures an event's attributes report.
func EventMeasuresOf(attributes map[string]any) EventMeasures {
	var measures EventMeasures
	for _, measure := range eventMeasures {
		if value, ok := attributes[measure.attribute]; ok {
			measure.read(&measures, value)
		}
	}
	return measures
}

// ProjectEvent is what analytics holds of a stored event.
func ProjectEvent(event SecurityEvent) ProjectedEvent {
	return ProjectedEvent{
		Type:          event.Type,
		ApplicationID: event.ApplicationID,
		EnvironmentID: event.EnvironmentID,
		AgentID:       event.AgentID,
		PolicyID:      event.PolicyID,
		PolicyVersion: event.PolicyVersion,
		Hook:          event.Hook,
		OccurredAt:    event.OccurredAt,
		EventMeasures: EventMeasuresOf(event.Attributes),
	}
}

func integerNumber(value any) *int64 {
	if whole, ok := wholeNumber(value); ok {
		n := int64(whole)
		return &n
	}
	return nil
}

func naturalNumber(value any) *uint64 {
	if whole, ok := wholeNumber(value); ok && whole >= 0 {
		n := uint64(whole)
		return &n
	}
	return nil
}

func finiteNumber(value any) *float64 {
	var n float64
	switch number := value.(type) {
	case float64:
		n = number
	case int:
		n = float64(number)
	case int64:
		n = float64(number)
	default:
		return nil
	}
	if math.IsInf(n, 0) || math.IsNaN(n) {
		return nil
	}
	return &n
}
