package site

import (
	"bytes"
	"errors"
	"html/template"
	"kitty/database"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/gorilla/csrf"
	"github.com/gosimple/slug"
	"gorm.io/gorm"
)

func RenderTemplate(w http.ResponseWriter, r *http.Request, name string, data any) {
	renderPage(w, r, name, data, http.StatusOK, "")
}

func renderPage(w http.ResponseWriter, r *http.Request, name string, data any, status int, message string) {
	user := getSignedInUserOrNil(r)
	global := map[string]any{
		"Dashboard": user != nil && strings.HasPrefix(name, "dashboard/"),
		"Page":      name, "Error": message, "Username": r.PostForm.Get("username"),
		"Prefix": sitePrefix(), "Suffix": suffix(), "MaxHandleLength": maxHandleLength(),
		"CurrentUser": user, "Invite": inviteOnly(), "Admin": user != nil && isAdmin(user.ID),
		"CSRFToken": csrf.Token(r), "CSRFField": csrf.TemplateField(r),
		"Projects": witchProjects,
		"Inks":     inkCost,
	}
	if r.URL.Path == "/dashboard/offline" || r.URL.Path == "/dashboard/offline/editor" {
		global["Shell"], global["CSRFToken"], global["CSRFField"] = true, "", ""
	}
	if name == "signup" && status != http.StatusForbidden {
		global["InviteCode"] = r.PostForm.Get("invite")
	}
	base, _ := r.Context().Value(assetBaseKey{}).(string)
	if base == "" {
		base = "/assets/"
	}
	t, err := template.New("layout.html").Funcs(template.FuncMap{
		"assets": func() string { return base },
		"join":   strings.Join, "origin": Origin, "short": shortOrigin,
		"contains": slices.Contains[[]string, string], "label": fieldLabel,
	}).ParseFiles("templates/layout.html", "templates/"+name+".html")
	var b bytes.Buffer
	if err == nil {
		err = t.Execute(&b, map[string]any{"Global": global, "Data": data})
	}
	if err != nil {
		log.Print(err)
		http.Error(w, "Cannot render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(b.Bytes())
}

type recent struct {
	Handle, Path, Title, URL string
	Date                     time.Time
}

func discovery() []recent {
	var sites []database.Site
	var posts []recent
	if err := database.ActiveSites(database.GetDB()).Find(&sites).Error; err != nil {
		return nil
	}
	for _, s := range sites {
		for _, r := range listed(s.Source) {
			if r.Discover && s.Source.Types[r.Type].Archive {
				posts = append(posts, recent{s.Handle, r.Path, r.Title, Origin(&s) + "/" + r.Path + "/", r.Published})
			}
		}
	}
	sort.Slice(posts, func(i, j int) bool { return posts[i].Date.After(posts[j].Date) })
	return posts[:min(len(posts), 150)]
}

func Home(w http.ResponseWriter, r *http.Request) { RenderTemplate(w, r, "home", discovery()) }

func change(user uint, fn func(*gorm.DB, *database.Site) (string, bool, error)) error {
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		var s database.Site
		if err := database.ActiveSites(tx).Where("user_id=?", user).First(&s).Error; err != nil {
			return err
		}
		message, publish, err := fn(tx, &s)
		if err != nil {
			return err
		}
		if publish {
			if err := activate(tx, &s); err != nil {
				return err
			}
		}
		s.NextPublish = nil
		for _, e := range s.Source.Entries {
			if e.Scheduled != nil && (s.NextPublish == nil || e.Scheduled.Published.Before(*s.NextPublish)) {
				s.NextPublish = &e.Scheduled.Published
			}
		}
		if err := tx.Save(&s).Error; err != nil {
			return err
		}
		if message == "" {
			return nil
		}
		return s.Queue(tx, message, strings.HasPrefix(message, "Edit draft") || message == database.HedgewitchCheckpoint)
	})
}

func DashboardRoutes(r chi.Router) {
	r.Get("/", dashboard)
	r.Get("/library", library)
	r.Get("/hedgewitch", hedgewitch)
	r.Post("/hedgewitch", hedgewitch)
	r.Get("/offline", dashboard)
	r.Get("/offline/editor", dashboard)
	r.Get("/admin", administration)
	r.Post("/admin", administration)
	r.Get("/entry/{id}", dashboard)
	r.Post("/entry/{id}", edit)
	r.Get("/preview/{id}", preview)
	r.Get("/settings", dashboard)
	r.Get("/theme/{theme}", themePreview)
	r.Post("/theme", themePreview)
	r.Post("/settings", settings)
	r.Post("/type", settings)
	r.Post("/snippets", settings)
	r.Post("/domain", settings)
	r.Post("/backup", settings)
	r.Post("/backup/key", mirrorKey)
	r.Post("/delete-account", settings)
	r.Get("/media", mediaLibrary)
	r.Post("/media", upload)
	r.Post("/media/remove", removeMedia)
	r.Get("/media/{name}", privateImage)
	r.Get("/download/{kind}", download)
	r.Get("/history", history)
	r.Post("/history", restoreRevision)
}

func ownSite(w http.ResponseWriter, r *http.Request) *database.Site {
	user := signedInUser(w, r)
	if user == nil {
		return nil
	}
	var s database.Site
	if err := database.GetDB().Where("user_id=?", user.ID).First(&s).Error; err != nil {
		http.Error(w, "Site unavailable", http.StatusInternalServerError)
		return nil
	}
	return &s
}

func dashboard(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	data := map[string]any{"Site": s, "Uploads": uploadsEnabled()}
	name := "dashboard"
	if r.URL.Path == "/dashboard/offline" || r.URL.Path == "/dashboard/offline/editor" {
		w.Header().Set("X-Kitty-Site", s.Repository)
	}
	if r.URL.Path == "/dashboard/offline" {
		RenderTemplate(w, r, "dashboard/offline", data)
		return
	}
	id := chi.URLParam(r, "id")
	if r.URL.Path == "/dashboard/offline/editor" {
		id = "new"
	}
	if id != "" {
		name = "editor"
		e := s.Source.Entries[id]
		drafts := indexDrafts(s.Source)
		if id == "new" {
			draftID := r.URL.Query().Get("draft")
			if parsed, err := uuid.Parse(draftID); err != nil || parsed.String() != draftID {
				draftID = uuid.NewString()
			}
			if s.Source.Entries[draftID] != nil {
				http.Redirect(w, r, "/dashboard/entry/"+draftID, http.StatusSeeOther)
				return
			}
			if match, exists := drafts[wikiKey(r.URL.Query().Get("title"))]; exists {
				if match == "" {
					http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
				} else {
					http.Redirect(w, r, "/dashboard/entry/"+match, http.StatusSeeOther)
				}
				return
			}
			kind := r.URL.Query().Get("type")
			if kind == "" {
				kind = "post"
			}
			if _, ok := s.Source.Types[kind]; !ok {
				http.NotFound(w, r)
				return
			}
			e = &database.Entry{Draft: &database.Revision{ID: draftID, Type: kind, Language: "en"}}
		}
		if e == nil || e.Trashed {
			http.NotFound(w, r)
			return
		}
		data["Entry"], data["Current"] = e, e.Current()
		if e.Live != nil {
			data["Permalink"] = shortOrigin(s) + permalink(e.Live.ID)
		}
		idx := indexWiki(s.Source)
		data["Wiki"] = wikiSuggestions(s.Source, idx, drafts)
		data["Unresolved"], data["WikiBindings"] = idx.review(s.Source, e.Current(), drafts)
		tags := map[string]bool{}
		for _, row := range s.Source.Entries {
			for _, tag := range row.Current().Tags {
				tags[tag] = true
			}
		}
		data["Tags"] = sortedKeys(tags)
	} else if r.URL.Path == "/dashboard/settings" {
		name = "settings"
		data["Themes"] = themes
		data["DomainIPs"] = os.Getenv("KITTY_DOMAIN_IPS")
		data["GitHosts"] = os.Getenv("KITTY_GIT_HOSTS")
	} else {
		var entries []*database.Entry
		for _, e := range s.Source.Entries {
			entries = append(entries, e)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Current().Updated.After(entries[j].Current().Updated) })
		data["Entries"] = entries
		missing := map[string]bool{}
		idx, drafts := indexWiki(s.Source), indexDrafts(s.Source)
		for _, e := range entries {
			if e.Trashed {
				continue
			}
			names, _ := idx.review(s.Source, e.Current(), drafts)
			for _, name := range names {
				_, exists := drafts[wikiKey(name)]
				missing[name] = !exists
			}
		}
		data["Missing"] = missing
	}
	if name != "editor" {
		var count int64
		database.GetDB().Model(&database.File{}).Where("site_id=? AND name=?", s.ID, "html/index.html").Count(&count)
		data["HasWebsite"] = count != 0
	}
	RenderTemplate(w, r, "dashboard/"+name, data)
}

func edit(w http.ResponseWriter, r *http.Request) {
	user := signedInUser(w, r)
	if user == nil {
		return
	}
	id := chi.URLParam(r, "id")
	version, err := strconv.ParseUint(r.FormValue("version"), 10, 64)
	if err != nil {
		http.Error(w, "Missing revision", http.StatusBadRequest)
		return
	}
	action := r.FormValue("action")
	var result database.Entry
	var missing, bindings []string
	missingMedia := map[string]bool{}
	err = change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		if site := r.Header.Get("X-Kitty-Site"); site != "" && site != s.Repository {
			return "", false, database.ErrConflict
		}
		e := s.Source.Entries[id]
		if e != nil && e.Version != version {
			return "", false, database.ErrConflict
		}
		if action == "save" {
			// Check offline photo dependencies in the same transaction as the
			// draft so that removal cannot slip between the check and the save.
			for _, name := range r.PostForm["required_media"] {
				missingMedia[name] = true
			}
			if len(missingMedia) != 0 {
				for _, name := range s.Source.Media {
					delete(missingMedia, name)
				}
				if len(missingMedia) != 0 {
					return "", false, errors.New("missing draft photos")
				}
			}
			d := database.Revision{ID: id, Title: strings.TrimSpace(r.FormValue("title")), Body: r.FormValue("body"), Path: strings.Trim(r.FormValue("path"), "/"), Type: r.FormValue("type"), Language: r.FormValue("language"), Description: r.FormValue("description"), Image: r.FormValue("image"), Unlisted: r.FormValue("unlisted") == "on", Discover: r.FormValue("discover") == "on"}
			var previous *database.Revision
			if e != nil {
				previous = e.Current()
			}
			idx := indexWiki(s.Source)
			idx.bind(&d, previous)
			d.Aliases = commaList(r.FormValue("aliases"))
			if err := readFields(r, &d, s.Source.Types[d.Type]); err != nil {
				return "", false, err
			}
			d.Tags = commaList(r.FormValue("tags"))
			if err := s.Source.SaveDraft(d, version); err != nil {
				return "", false, err
			}
			result = *s.Source.Entries[id]
			missing, bindings = idx.review(s.Source, result.Current(), indexDrafts(s.Source))
			return "Edit draft: " + d.Title, false, nil
		}
		if e == nil || e.Trashed != (action == "restore") {
			return "", false, errors.New("entry unavailable")
		}
		title := e.Current().Title
		now := time.Now().UTC()
		rebuild := false
		switch action {
		case "publish", "schedule":
			if e.Draft == nil {
				return "", false, errors.New("save a draft first")
			}
			if e.Draft.Path == "" {
				e.Draft.Path = slug.Make(e.Draft.Title)
				if prefix := s.Source.Types[e.Draft.Type].Prefix; prefix != "" {
					e.Draft.Path = prefix + "/" + e.Draft.Path
				}
			}
			if !database.ValidPath(e.Draft.Path) || e.Draft.Title == "" {
				return "", false, errors.New("set a title and a valid path")
			}
			if action == "publish" {
				if err := promote(&s.Source, id, false, now); err != nil {
					return "", false, err
				}
				rebuild = true
			} else {
				at, err := time.Parse(time.RFC3339, r.FormValue("at"))
				if err != nil || !at.After(now) {
					return "", false, errors.New("choose a future time")
				}
				pinned := *e.Draft
				pinned.Published = at.UTC()
				if _, used := s.Source.Redirects[pinned.Path]; used {
					return "", false, errors.New("path reserved by redirect")
				}
				for key, other := range s.Source.Entries {
					if key != id && (other.Live != nil && other.Live.Path == pinned.Path || other.Scheduled != nil && other.Scheduled.Path == pinned.Path) {
						return "", false, errors.New("path already in use")
					}
				}
				e.Scheduled = &pinned
				e.Version++
			}
		case "restore", "trash", "unpublish":
			rebuild = e.Live != nil
			e.Trashed = action == "trash"
			e.Draft = e.Current()
			e.Draft.Published = time.Time{}
			e.Live, e.Scheduled = nil, nil
			e.Version++
			if s.Source.Home == id {
				s.Source.Home = ""
			}
		case "cancel":
			e.Scheduled = nil
			e.Version++
		default:
			return "", false, errors.New("unknown action")
		}
		result = *e
		bindings = sortedKeys(e.Current().Wiki)
		return action + ": " + title, rebuild, nil
	})
	if err != nil {
		if len(missingMedia) != 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"missingMedia": sortedKeys(missingMedia)})
			return
		}
		code := 400
		if errors.Is(err, database.ErrConflict) {
			code = 409
		}
		http.Error(w, err.Error(), code)
		return
	}
	if action == "restore" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	writeJSON(w, 200, map[string]any{"version": result.Version, "path": result.Current().Path, "unresolved": missing, "wikiBindings": bindings})
}

func preview(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	id := chi.URLParam(r, "id")
	e := s.Source.Entries[id]
	if e == nil || e.Trashed {
		http.NotFound(w, r)
		return
	}
	copy := *e.Current()
	copy.Path = "preview-" + id
	if copy.Published.IsZero() {
		copy.Published = time.Now().UTC()
	}
	if copy.Title == "" {
		copy.Title = "Untitled"
	}
	e.Live = &copy
	refs := localReferences(s.Source, Origin(s), shortOrigin(s))
	files, err := renderSite(s.Source, nil, Origin(s), refs, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox allow-same-origin; default-src 'none'; style-src 'unsafe-inline'; img-src 'self' https:; frame-ancestors 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "private, no-store")
	if r.URL.Query().Get("format") == "gemini" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(files["gemini/"+copy.Path+"/index.gmi"])
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(bytes.ReplaceAll(files["html/"+copy.Path+"/index.html"], []byte(`"/media/`), []byte(`"/dashboard/media/`)))
}

func settings(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	var err error
	switch r.URL.Path {
	case "/dashboard/type":
		err = change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
			return "Update entry types", true, updateType(r, &current.Source)
		})
	case "/dashboard/snippets":
		err = change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
			return "Update snippets", true, updateSnippets(r, &current.Source)
		})
	case "/dashboard/domain":
		err = defaultChecks().action(r, *s)
	case "/dashboard/backup":
		err = backupSettings(r, s)
	case "/dashboard/delete-account":
		if r.FormValue("confirm") != s.Handle {
			http.Error(w, "Confirm your handle", http.StatusBadRequest)
			return
		}
		err = database.GetDB().Transaction(func(tx *gorm.DB) error {
			var current database.Site
			if err := tx.First(&current, s.ID).Error; err != nil {
				return err
			}
			current.Source = database.NewSource(current.Handle)
			if err := activate(tx, &current); err != nil {
				return err
			}
			for _, m := range []any{&database.Change{}, &database.File{}, &database.Media{}} {
				if err := tx.Where("site_id=?", s.ID).Delete(m).Error; err != nil {
					return err
				}
			}
			if err := tx.Unscoped().Where("user_id=?", s.UserID).Delete(&database.Passkey{}).Error; err != nil {
				return err
			}
			if err := tx.Delete(s).Error; err != nil {
				return err
			}
			if err := tx.Where("user_id = ?", s.UserID).Delete(&database.Login{}).Error; err != nil {
				return err
			}
			return tx.Unscoped().Delete(&database.User{}, s.UserID).Error
		})
		if err == nil {
			UserLogout(w, r)
			return
		}
	default:
		err = change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
			src := &current.Source
			section := r.FormValue("section")
			if section != "site" {
				if err := updateAppearance(r, src); err != nil {
					return "", false, err
				}
				src.CSS = sanitizeCustomCSS(r.FormValue("css"))
				if section == "themes" {
					return "Update site theme", true, nil
				}
			}
			if section == "site" || r.PostForm.Has("theme") {
				src.Nav = r.PostForm["nav"]
				for _, id := range src.Nav {
					if e := src.Entries[id]; e == nil || e.Live == nil || e.Live.Unlisted {
						return "", false, errors.New("choose published, listed navigation links")
					}
				}
			}
			src.Title = strings.TrimSpace(r.FormValue("title"))
			src.Header = r.FormValue("header")
			src.Home = r.FormValue("home")
			if src.Title == "" {
				return "", false, errors.New("set a site title")
			}
			if home := src.Entries[src.Home]; src.Home != "" && (home == nil || home.Live == nil || home.Live.Unlisted) {
				return "", false, errors.New("choose a listed homepage")
			}
			switch r.FormValue("backlinks") {
			case "", "off":
				src.Backlinks, src.LocalBacklinksOnly = false, false
			case "local":
				src.Backlinks, src.LocalBacklinksOnly = true, true
			case "all", "on": // Older settings forms submitted a checkbox.
				src.Backlinks, src.LocalBacklinksOnly = true, false
			default:
				return "", false, errors.New("choose a valid backlink setting")
			}
			src.DisableRename = r.FormValue("disable_rename") == "on"
			src.FeedSummary = r.FormValue("feed_summary") == "on"
			return "Update site settings", true, nil
		})
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/dashboard/settings", http.StatusSeeOther)
}

func download(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	kind := chi.URLParam(r, "kind")
	out := Tree{}
	switch kind {
	case "source":
		media, err := loadMedia(database.GetDB(), s.ID)
		if err == nil {
			out, err = sourceFiles(s.Source, media)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "published":
		var files []database.File
		if err := database.GetDB().Where("site_id=?", s.ID).Find(&files).Error; err != nil || len(files) == 0 {
			http.Error(w, "Nothing published yet", http.StatusNotFound)
			return
		}
		for _, f := range files {
			out[f.Name] = f.Data
		}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename="+s.Handle+"-"+kind+".zip")
	if err := out.Zip(w); err != nil {
		log.Print(err)
	}
}
