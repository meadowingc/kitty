package site

import (
	"encoding/json"
	"kitty/database"
	"net/http"
	"strings"

	"github.com/gorilla/csrf"
)

// Match the editor's form values, not the portable site source. Only the
// current working copy belongs on the device, never trash or older revisions.
func draftFields(r *database.Revision) map[string]string {
	fields := map[string]string{
		"title": r.Title, "body": r.Body, "type": r.Type, "path": r.Path,
		"tags": strings.Join(r.Tags, ", "), "aliases": strings.Join(r.Aliases, ", "),
		"description": r.Description, "image": r.Image, "language": r.Language,
	}
	if r.Unlisted {
		fields["unlisted"] = "on"
	}
	if r.Discover {
		fields["discover"] = "on"
	}
	for name, value := range r.Fields {
		fields["field_"+r.Type+"_"+name] = value
	}
	return fields
}

func library(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	if site := r.Header.Get("X-Kitty-Site"); site != "" && site != s.Repository {
		http.Error(w, "Sign in to the original account to sync.", http.StatusConflict)
		return
	}
	ids := r.URL.Query()["id"]
	if len(ids) > 64 {
		http.Error(w, "Too many entries requested", http.StatusBadRequest)
		return
	}
	entries := map[string]any{}
	add := func(id string, e *database.Entry) {
		if e == nil || e.Trashed || e.Current() == nil {
			return
		}
		d := e.Current()
		row := map[string]any{
			"id": id, "version": e.Version, "data": draftFields(d), "updated": d.Updated.UnixMilli(),
			"live": e.Live != nil, "draft": e.Draft != nil, "bindings": sortedKeys(d.Wiki),
		}
		if len(ids) == 0 {
			// Size the wire representation, including custom fields and wiki bindings.
			raw, _ := json.Marshal(row)
			row = map[string]any{"version": e.Version, "updated": d.Updated.UnixMilli(), "bytes": len(raw)}
		}
		entries[id] = row
	}
	if len(ids) == 0 {
		for id, e := range s.Source.Entries {
			add(id, e)
		}
	} else {
		for _, id := range ids {
			add(id, s.Source.Entries[id])
		}
	}
	result := map[string]any{
		"site": s.Repository, "csrf": csrf.Token(r), "entries": entries,
	}
	if len(ids) == 0 {
		result["media"] = s.Source.Media
	}
	writeJSON(w, http.StatusOK, result)
}
