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
	"slices"
	"strconv"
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
		var used int
		if err := tx.Model(&database.Media{}).Select("COALESCE(SUM(length(data)),0)").Where("site_id=?", s.ID).Scan(&used).Error; err != nil {
			return "", false, err
		}
		if used+len(image) > limit("MEDIA_BYTES", 250<<20) {
			return "", false, errors.New("site storage quota reached")
		}
		s.Source.Media = append(s.Source.Media, name)
		return "Upload image", false, tx.Create(&database.Media{SiteID: s.ID, Name: name, Data: image}).Error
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
	if database.GetDB().Where("site_id=? AND name=?", s.ID, chi.URLParam(r, "name")).First(&image).Error != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Kitty-Site", s.Repository)
	w.Header().Set("Content-Type", "image/webp")
	w.Write(image.Data)
}
