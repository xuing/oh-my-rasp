package declarative

import "strings"

// RequestEvidence is what of an event a condition on field may read: its
// attributes and message, or why they cannot answer it. A rule reads one view
// of the request's URI, the application's ("" or "wrapper") or the servlet
// container's ("container"), and the agent records which of them it saw; the
// other view, or a file path that shares an attribute name, is no answer.
func RequestEvidence(source, hook, field string, attrs map[string]any, message string) (map[string]any, string, string) {
	recorded, _ := detail(attrs, "uri_source")
	containerURI, containerSeen := detail(attrs, "container_uri")
	if source == "" {
		if recorded == "" && !containerSeen {
			// An event from before agents recorded the view.
			return attrs, message, ""
		}
		source = "wrapper"
	}
	if source == "container" && containerURI == "" {
		return nil, "", "container URI was not observed"
	}
	name, _ := NormalizeFieldOp(field, "")
	switch name {
	case "request.uri", "uri":
		uri, seen := containerURI, containerSeen
		if source == "wrapper" {
			uri, seen = detail(attrs, "request_uri")
			if !seen && recorded == "" && !containerSeen {
				uri, seen = attrs["request.uri"].(string)
			}
		}
		if !seen {
			return nil, "", source + " URI was not observed"
		}
		return map[string]any{"request.uri": uri}, "", ""
	case "arg", "argument", "payload", "request.correlated":
		// The argument of a request rule is its request line, which holds the URI.
		if !strings.EqualFold(hook, "request") {
			break
		}
		payload, seen := detail(attrs, "payload")
		if recorded != source || (name != "request.correlated" && !seen) {
			return nil, "", source + " request argument was not observed"
		}
		if name != "request.correlated" {
			return map[string]any{"payload": payload}, "", ""
		}
	}
	return attrs, message, ""
}

// detail is a text detail of the event, under the name the daemon uploads it
// by or the plain one of a hand-written event.
func detail(attrs map[string]any, key string) (string, bool) {
	value, exists := attrs[DetailPrefix+key]
	if !exists {
		value = attrs[key]
	}
	text, ok := value.(string)
	return text, ok
}
