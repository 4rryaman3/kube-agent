package policy

import (
	"encoding/json"
	"net/url"
)

const maxDescribedCommandBytes = 4096

// Details is what an approver needs beyond the classified request.
type Details struct {
	Command []string
	// CommandOmittedBytes is how much of an oversized command was left out.
	CommandOmittedBytes int
	Container           string
	ObjectName          string
}

// Describe reads the exec command and container from the query, and the name
// of a new object from its body. ObjectName stays empty when the body is not
// JSON or names no object.
func Describe(r Request, rawQuery string, body []byte) Details {
	var out Details
	if r.Resource == "pods" && (r.Subresource == "exec" || r.Subresource == "attach") {
		query, _ := url.ParseQuery(rawQuery)
		out.Container = query.Get("container")
		used := 0
		for _, arg := range query["command"] {
			if room := maxDescribedCommandBytes - used; len(arg) > room {
				out.CommandOmittedBytes += len(arg) - room
				arg = arg[:room]
				if room == 0 {
					continue
				}
			}
			used += len(arg)
			out.Command = append(out.Command, arg)
		}
	}
	if r.Verb == "create" && r.Name == "" {
		// Kubernetes field names are case sensitive, but struct decoding here is
		// not, so decode into maps to read the same name the API server will.
		var object map[string]any
		if json.Unmarshal(body, &object) == nil {
			if metadata, ok := object["metadata"].(map[string]any); ok {
				out.ObjectName, _ = metadata["name"].(string)
			}
		}
	}
	return out
}

// StreamKey identifies a streaming operation regardless of its HTTP method.
// kubectl opens exec, attach and port-forward with GET, then retries the same
// URL with POST when the first attempt is refused.
func StreamKey(r Request, rawQuery string) string {
	r.Verb = ""
	return Fingerprint(r, rawQuery, nil)
}
