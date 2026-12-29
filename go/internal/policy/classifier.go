package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
)

type Request struct {
	Verb, APIGroup, Version, Resource, Subresource, Namespace, Name string
	NonResourceURL                                                  string
	Watch, Upgrade                                                  bool
}

func Classify(method, path, rawQuery string, headers http.Header) (Request, bool) {
	parts := split(path)
	out := Request{Upgrade: strings.Contains(strings.ToLower(headers.Get("Connection")), "upgrade") || headers.Get("Upgrade") != ""}
	if path == "/api" || path == "/apis" || path == "/version" || strings.HasPrefix(path, "/openapi/") {
		out.NonResourceURL = path
		out.Verb = verb(method, "", false)
		return out, out.Verb != ""
	}
	i := 0
	if len(parts) >= 2 && parts[0] == "api" {
		out.Version = parts[1]
		i = 2
	} else if len(parts) >= 3 && parts[0] == "apis" {
		out.APIGroup = parts[1]
		out.Version = parts[2]
		i = 3
	} else {
		return out, false
	}
	if i < len(parts) && parts[i] == "watch" {
		if method != http.MethodGet {
			return out, false
		}
		out.Watch = true
		i++
	}
	// Core Namespace objects and their subresources are cluster scoped.
	namespaceObject := out.APIGroup == "" && (len(parts) == i+2 ||
		(len(parts) == i+3 && (parts[i+2] == "status" || parts[i+2] == "finalize")))
	if i+1 < len(parts) && parts[i] == "namespaces" && !namespaceObject {
		out.Namespace = parts[i+1]
		i += 2
	}
	if i >= len(parts) {
		out.NonResourceURL = path
		out.Verb = verb(method, "", false)
		return out, out.Verb != ""
	}
	out.Resource = parts[i]
	i++
	if i < len(parts) {
		out.Name = parts[i]
		i++
	}
	if i < len(parts) {
		out.Subresource = parts[i]
	}
	q, _ := url.ParseQuery(rawQuery)
	if method == http.MethodGet && (strings.EqualFold(q.Get("watch"), "true") || q.Get("watch") == "1") {
		out.Watch = true
	}
	out.Verb = verb(method, out.Name, out.Watch)
	return out, out.Resource != "" && out.Verb != ""
}

// Fingerprint identifies one exact operation. The query is part of it because
// exec carries its command there: an approval must not cover another command.
func Fingerprint(r Request, rawQuery string, body []byte) string {
	bh := sha256.Sum256(body)
	canonical := strings.Join([]string{r.Verb, r.APIGroup, r.Version, r.Namespace, r.Resource, r.Name, r.Subresource, r.NonResourceURL, b(r.Watch), b(r.Upgrade), rawQuery, hex.EncodeToString(bh[:])}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}
func split(path string) []string {
	raw := strings.Split(strings.Trim(path, "/"), "/")
	out := raw[:0]
	for _, p := range raw {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
func verb(method, name string, watch bool) string {
	if watch {
		return "watch"
	}
	switch method {
	case http.MethodGet:
		if name != "" {
			return "get"
		}
		return "list"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodPatch:
		return "patch"
	case http.MethodDelete:
		if name != "" {
			return "delete"
		}
		return "deletecollection"
	}
	return ""
}
func b(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
