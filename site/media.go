package site

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"kitty/database"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

func limit(name string, fallback int) int {
	n, err := strconv.Atoi(os.Getenv("KITTY_" + name))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
func uploadsEnabled() bool { return os.Getenv("KITTY_UPLOADS") == "1" }

func LimitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 2 << 20
		if r.URL.Path == "/dashboard/media" {
			n = limit("UPLOAD_BYTES", 10<<20) + 65536
		}
		r.Body = http.MaxBytesReader(w, r.Body, int64(n))
		next.ServeHTTP(w, r)
	})
}

var processing = make(chan struct{}, 2)

func optimize(ctx context.Context, data []byte) ([]byte, error) {
	select {
	case processing <- struct{}{}:
		defer func() { <-processing }()
	default:
		return nil, errors.New("image processor busy; retry shortly")
	}
	format := ""
	switch http.DetectContentType(data) {
	case "image/jpeg":
		format = "jpeg"
	case "image/png":
		format = "png"
	case "image/webp":
		format = "webp"
	default:
		if len(data) >= 12 && string(data[4:8]) == "ftyp" && slices.Contains([]string{"heic", "heix", "mif1", "avif"}, string(data[8:12])) {
			format = "heic"
		}
	}
	if format == "" {
		return nil, errors.New("choose a JPEG, PNG, WebP or HEIC image")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "magick", append([]string{"-limit", "thread", "1", "-limit", "memory", "256MiB", "-limit", "map", "512MiB", "-limit", "disk", "0", "-limit", "width", "16000", "-limit", "height", "16000", format + ":-[0]"}, args...)...)
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Output()
	}
	dimensions, err := run("-format", "%w %h", "info:")
	var width, height int64
	n, _ := fmt.Sscan(string(dimensions), &width, &height)
	if err != nil || n != 2 || width*height > int64(limit("IMAGE_PIXELS", 50000000)) {
		return nil, errors.New("cannot decode this image within configured limits; check image size and codecs")
	}
	side := limit("IMAGE_SIDE", 1600)
	floor := min(limit("IMAGE_QUALITY_FLOOR", 74), 100)
	for attempt := 0; attempt < 5; attempt++ {
		args := []string{"-auto-orient", "-colorspace", "sRGB", "-resize", fmt.Sprintf("%dx%d>", side, side), "-strip"}
		if format == "png" && attempt == 0 {
			args = append(args, "-define", "webp:lossless=true")
		}
		output, err := run(append(args, "-quality", strconv.Itoa(max(floor, 84-5*attempt)), "webp:-")...)
		if err != nil || len(output) == 0 {
			return nil, errors.New("image conversion failed; check ImageMagick WebP support")
		}
		if len(output) <= limit("IMAGE_BYTES", 300<<10) {
			return output, nil
		}
		side = side * 4 / 5
	}
	return nil, errors.New("cannot meet the size limit without losing quality")
}

func upload(w http.ResponseWriter, r *http.Request) {
	user := signedInUser(w, r)
	if user == nil {
		return
	}
	if !uploadsEnabled() {
		http.Error(w, "Uploads disabled", http.StatusForbidden)
		return
	}
	f, _, err := r.FormFile("image")
	if err != nil {
		http.Error(w, "Missing or oversized file", http.StatusBadRequest)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil || len(data) > limit("UPLOAD_BYTES", 10<<20) {
		http.Error(w, "Upload too large", http.StatusRequestEntityTooLarge)
		return
	}
	image, err := optimize(r.Context(), data)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	name := uuid.NewString() + ".webp"
	if id := r.Header.Get("X-Kitty-Upload"); id != "" {
		if parsed, err := uuid.Parse(id); err != nil || parsed.String() != id {
			http.Error(w, "Invalid upload ID", http.StatusBadRequest)
			return
		}
		name = id + ".webp"
	}
	err = change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		if site := r.Header.Get("X-Kitty-Site"); site != "" && site != s.Repository {
			return "", false, database.ErrConflict
		}
		if slices.Contains(s.Source.Media, name) {
			return "", false, nil
		}
		// A cached WebP can be the exact copy still held for a queued backup.
		// Don't replace it with a second, lossy encoding under the same name.
		if r.Header.Get("X-Kitty-Upload") != "" && http.DetectContentType(data) == "image/webp" && !bytes.Equal(data, image) {
			var count int64
			if err := tx.Model(&database.Media{}).Where("site_id=? AND name=? AND data=?", s.ID, name, data).Count(&count).Error; err != nil {
				return "", false, err
			}
			if count != 0 {
				image = data
			}
		}
		return "Upload image", false, addMedia(tx, s, Tree{name: image})
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, 201, map[string]string{"url": "/media/" + name})
}

func privateImage(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	var image database.Media
	name := chi.URLParam(r, "name")
	if !slices.Contains(s.Source.Media, name) || database.GetDB().Where("site_id=? AND name=?", s.ID, name).First(&image).Error != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Kitty-Site", s.Repository)
	w.Header().Set("Content-Type", "image/webp")
	w.Write(image.Data)
}

func addMedia(tx *gorm.DB, s *database.Site, images Tree) error {
	if len(images) == 0 {
		return nil
	}
	var used int
	if err := tx.Model(&database.Media{}).Select("COALESCE(SUM(length(data)),0)").
		Where("site_id=? AND name IN (SELECT value FROM sites, json_each(sites.source, '$.Media') WHERE sites.id=?)", s.ID, s.ID).
		Scan(&used).Error; err != nil {
		return err
	}
	for _, name := range sortedKeys(images) {
		data := images[name]
		used += len(data)
		if used > limit("MEDIA_BYTES", 250<<20) {
			return errors.New("site storage quota reached")
		}
		// A pending snapshot may still need the original bytes under this name.
		var existing database.Media
		if err := tx.Where("site_id=? AND name=?", s.ID, name).Limit(1).Find(&existing).Error; err != nil {
			return err
		}
		if existing.SiteID == 0 {
			if err := tx.Create(&database.Media{SiteID: s.ID, Name: name, Data: data}).Error; err != nil {
				return err
			}
		} else if !bytes.Equal(existing.Data, data) {
			return errors.New("image name already in use")
		}
		s.Source.Media = append(s.Source.Media, name)
	}
	return nil
}

// Queued snapshots contain names, not bytes. Once the queue drains, only
// images in the current source still need to be kept in SQLite.
func pruneMedia(tx *gorm.DB, siteID uint) error {
	return tx.Where(`site_id=? AND NOT EXISTS (SELECT 1 FROM changes WHERE site_id=?)
		AND name NOT IN (SELECT value FROM sites, json_each(sites.source, '$.Media') WHERE sites.id=? AND value IS NOT NULL)`,
		siteID, siteID, siteID).Delete(&database.Media{}).Error
}

type mediaUse struct {
	ID       string   `json:"id,omitempty"`
	Title    string   `json:"title"`
	Trash    bool     `json:"trash,omitempty"`
	Versions []string `json:"versions,omitempty"`
}

type mediaItem struct {
	Name  string     `json:"name"`
	Bytes int        `json:"bytes"`
	Uses  []mediaUse `json:"uses"`
}

var mediaName = regexp.MustCompile(`[0-9a-f-]{36}\.webp`)

// Be conservative: even a literal filename in Markdown or a snippet may be reused later.
func imageNames(texts ...string) map[string]bool {
	names := map[string]bool{}
	for _, text := range texts {
		for _, name := range mediaName.FindAllString(text, -1) {
			names[name] = true
		}
	}
	return names
}

func revisionImages(r *database.Revision) map[string]bool {
	texts := []string{r.Body, r.Image}
	for _, value := range r.Fields {
		texts = append(texts, value)
	}
	return imageNames(texts...)
}

func mediaUses(tx *gorm.DB, s *database.Site) (map[string][]mediaUse, error) {
	uses := map[string][]mediaUse{}
	for _, id := range sortedKeys(s.Source.Entries) {
		e := s.Source.Entries[id]
		versions := map[string][]string{}
		add := func(r *database.Revision, label string) {
			if r == nil {
				return
			}
			for name := range revisionImages(r) {
				versions[name] = append(versions[name], label)
			}
		}
		add(e.Draft, "Draft")
		add(e.Live, "Published")
		add(e.Scheduled, "Scheduled")
		for name, labels := range versions {
			uses[name] = append(uses[name], mediaUse{ID: id, Title: e.Current().Title, Trash: e.Trashed, Versions: labels})
		}
	}
	texts := []string{s.Source.Header, s.Source.CSS, s.Source.Script}
	for _, code := range s.Source.Snippets {
		texts = append(texts, code)
	}
	for _, spec := range s.Source.Types {
		texts = append(texts, spec.Starter, spec.Layout)
	}
	for name := range imageNames(texts...) {
		uses[name] = append(uses[name], mediaUse{Title: "Site settings"})
	}
	// Also protect images included by generated Markdown, e.g. a Lua layout.
	var paths []string
	if err := tx.Model(&database.File{}).Where("site_id=? AND name LIKE 'html/media/%'", s.ID).Pluck("name", &paths).Error; err != nil {
		return nil, err
	}
	for _, path := range paths {
		name := strings.TrimPrefix(path, "html/media/")
		if len(uses[name]) == 0 {
			uses[name] = []mediaUse{{Title: "Published site"}}
		}
	}
	return uses, nil
}

func mediaLibrary(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	tx := database.GetDB()
	uses, err := mediaUses(tx, s)
	var rows []struct {
		Name  string
		Bytes int
	}
	if err != nil || tx.Model(&database.Media{}).Select("name, length(data) AS bytes").Where("site_id=?", s.ID).Scan(&rows).Error != nil {
		http.Error(w, "Could not load images", http.StatusInternalServerError)
		return
	}
	sizes := map[string]int{}
	for _, row := range rows {
		sizes[row.Name] = row.Bytes
	}
	items := make([]mediaItem, 0, len(s.Source.Media))
	for _, name := range s.Source.Media {
		items = append(items, mediaItem{Name: name, Bytes: sizes[name], Uses: uses[name]})
	}
	slices.Reverse(items)
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, map[string]any{"images": items, "limit": limit("MEDIA_BYTES", 250<<20)})
}

func removeMedia(w http.ResponseWriter, r *http.Request) {
	user := signedInUser(w, r)
	if user == nil {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid image selection", http.StatusBadRequest)
		return
	}
	names := r.PostForm["name"]
	if len(names) == 0 {
		http.Error(w, "Choose an unused image", http.StatusBadRequest)
		return
	}
	err := change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		if site := r.Header.Get("X-Kitty-Site"); site != "" && site != s.Repository {
			return "", false, database.ErrConflict
		}
		uses, err := mediaUses(tx, s)
		if err != nil {
			return "", false, err
		}
		remove := map[string]bool{}
		for _, name := range names {
			if len(uses[name]) != 0 {
				return "", false, errors.New("an image is now in use; refresh Media and try again")
			}
			remove[name] = true
		}
		before := len(s.Source.Media)
		s.Source.Media = slices.DeleteFunc(s.Source.Media, func(name string) bool { return remove[name] })
		if before-len(s.Source.Media) != len(remove) {
			return "", false, errors.New("image list changed; refresh Media and try again")
		}
		return "Remove unused images", false, nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
