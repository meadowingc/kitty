package site

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"kitty/database"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/image/webp"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type Tree map[string][]byte

func (files Tree) Zip(w io.Writer) error {
	z := zip.NewWriter(w)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		out, err := z.Create(name)
		if err != nil {
			return err
		}
		if _, err = out.Write(files[name]); err != nil {
			return err
		}
	}
	return z.Close()
}

type frontMatter struct {
	database.Revision `yaml:",inline"`
	Status            string
}

var revisionStatus = map[string]string{"entries": "published", "drafts": "draft", "scheduled": "scheduled", "trash": "trash"}

func sourceFiles(src database.Source, media Tree) (Tree, error) {
	config, err := yaml.Marshal(src)
	if err != nil {
		return nil, err
	}
	out := Tree{"kitty.yaml": config}
	for name, code := range src.Snippets {
		if !fieldName.MatchString(name) {
			return nil, errors.New("invalid snippet name")
		}
		out["snippets/"+name+".lua"] = []byte(code)
	}
	if src.Script != "" {
		out["assets/site.js"] = []byte(src.Script)
	}
	for _, name := range src.Media {
		data, ok := media[name]
		if !ok {
			return nil, fmt.Errorf("missing media: %s", name)
		}
		out["media/"+name] = data
	}
	for _, id := range slices.Sorted(maps.Keys(src.Entries)) {
		e := src.Entries[id]
		for status, r := range map[string]*database.Revision{"entries": e.Live, "drafts": e.Draft, "scheduled": e.Scheduled} {
			if r == nil {
				continue
			}
			if e.Trashed {
				status = "trash"
			}
			filename := status + "/" + r.Path + ".md"
			if _, exists := out[filename]; exists || r.Path == "" {
				filename = status + "/_" + id + ".md"
			}
			head, err := yaml.Marshal(frontMatter{*r, revisionStatus[status]})
			if err != nil {
				return nil, err
			}
			out[filename] = []byte("---\n" + string(head) + "---\n" + r.Body)
		}
	}
	return out, nil
}

var mediaPattern = regexp.MustCompile(`^[0-9a-f-]{36}\.webp$`)

func sourceFile(root fs.FS, name string, maxBytes int64) ([]byte, error) {
	info, err := fs.Lstat(root, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("invalid or oversized source file: %s", name)
	}
	return fs.ReadFile(root, name)
}

func readSource(root fs.FS) (database.Source, Tree, error) {
	var src database.Source
	raw, err := sourceFile(root, "kitty.yaml", 16<<20)
	if err != nil {
		return src, nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&src); err != nil {
		return src, nil, err
	}
	if src.Version != 1 || len(src.Types) == 0 || dec.Decode(new(any)) != io.EOF {
		return src, nil, errors.New("unsupported source format")
	}
	if src.Hedgewitch != nil && !validWitch(src.Hedgewitch) {
		return src, nil, errors.New("invalid Hedgewitch progress")
	}
	if src.Redirects == nil {
		src.Redirects = map[string]string{}
	}
	for name, spec := range src.Types {
		if err := validateType(name, spec); err != nil {
			return src, nil, err
		}
	}
	if _, err := appearance(src); err != nil {
		return src, nil, err
	}
	src.Snippets = map[string]string{}
	src.Entries = map[string]*database.Entry{}
	media := Tree{}
	remaining := int64(limit("MEDIA_BYTES", 250<<20))
	for _, name := range src.Media {
		id, err := uuid.Parse(strings.TrimSuffix(name, ".webp"))
		if err != nil || id.String()+".webp" != name || media[name] != nil {
			return src, nil, errors.New("invalid media name")
		}
		data, err := sourceFile(root, "media/"+name, remaining)
		if err != nil {
			return src, nil, err
		}
		remaining -= int64(len(data))
		cfg, err := webp.DecodeConfig(bytes.NewReader(data))
		if err != nil || int64(cfg.Width)*int64(cfg.Height) > int64(limit("IMAGE_PIXELS", 50000000)) {
			return src, nil, fmt.Errorf("invalid media: %s", name)
		}
		if _, err := webp.Decode(bytes.NewReader(data)); err != nil {
			return src, nil, fmt.Errorf("invalid media: %s", name)
		}
		media[name] = data
	}
	paths := map[string]string{}
	err = fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("not a plain file: %s", name)
		}
		if name == "kitty.yaml" || strings.HasPrefix(name, "media/") && media[strings.TrimPrefix(name, "media/")] != nil {
			return nil
		}
		status, _, _ := strings.Cut(name, "/")
		if name == "assets/site.js" || status == "snippets" && path.Ext(name) == ".lua" {
			data, err := sourceFile(root, name, 128<<10)
			if err != nil {
				return err
			}
			if name == "assets/site.js" {
				src.Script = string(data)
				return nil
			}
			key := strings.TrimSuffix(strings.TrimPrefix(name, "snippets/"), ".lua")
			if !fieldName.MatchString(key) || len(src.Snippets) >= 32 {
				return errors.New("invalid snippet source")
			}
			src.Snippets[key] = string(data)
			return nil
		}
		if path.Ext(name) != ".md" || revisionStatus[status] == "" {
			return fmt.Errorf("unexpected source file: %s", name)
		}
		data, err := sourceFile(root, name, 4<<20)
		if err != nil {
			return err
		}
		content, hasHeader := strings.CutPrefix(string(data), "---\n")
		header, body, ok := strings.Cut(content, "\n---\n")
		var fm frontMatter
		decoder := yaml.NewDecoder(strings.NewReader(header))
		decoder.KnownFields(true)
		if !ok || !hasHeader || !utf8.Valid(data) || decoder.Decode(&fm) != nil || fm.Status != revisionStatus[status] {
			return fmt.Errorf("invalid front matter: %s", name)
		}
		r := &fm.Revision
		r.Body = body
		_, known := src.Types[r.Type]
		if id, err := uuid.Parse(r.ID); err != nil || id.String() != r.ID || !known || r.Path != "" && !database.ValidPath(r.Path) {
			return fmt.Errorf("invalid entry: %s", name)
		}
		e := src.Entries[r.ID]
		if e == nil {
			e = &database.Entry{Version: 1}
			src.Entries[r.ID] = e
		}
		if e.Trashed {
			return fmt.Errorf("conflicting trash entry: %s", name)
		}
		switch status {
		case "entries", "scheduled":
			if r.Path == "" || r.Published.IsZero() || status == "entries" && r.Published.After(time.Now()) || strings.TrimSpace(r.Title) == "" || paths[r.Path] != "" && paths[r.Path] != r.ID {
				return fmt.Errorf("invalid published path or metadata: %s", name)
			}
			paths[r.Path] = r.ID
			if status == "entries" && e.Live == nil {
				e.Live = r
				return nil
			}
			if status == "scheduled" && e.Scheduled == nil {
				e.Scheduled = r
				return nil
			}
		case "drafts", "trash":
			if e.Draft == nil && (status != "trash" || e.Live == nil && e.Scheduled == nil) {
				e.Draft = r
				e.Trashed = status == "trash"
				return nil
			}
		}
		return fmt.Errorf("unexpected or duplicate entry: %s", name)
	})
	if err != nil {
		return src, nil, err
	}
	for id, e := range src.Entries {
		if e.Current() == nil {
			return src, nil, fmt.Errorf("no working or live revision: %s", id)
		}
	}
	if home := src.Entries[src.Home]; src.Home != "" && (home == nil || home.Live == nil || home.Live.Unlisted) {
		return src, nil, errors.New("invalid homepage")
	}
	for old, id := range src.Redirects {
		if !database.ValidPath(old) || paths[old] != "" || src.Entries[id] == nil {
			return src, nil, fmt.Errorf("invalid redirect: %s", old)
		}
	}
	return src, media, validateSnippets(src)
}

func loadMedia(tx *gorm.DB, id uint) (Tree, error) {
	var rows []database.Media
	if err := tx.Where("site_id = ?", id).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := Tree{}
	for _, row := range rows {
		out[row.Name] = row.Data
	}
	return out, nil
}
