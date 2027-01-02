package site

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"kitty/database"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

func TestGitAndStaticRecovery(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("KITTY_HISTORY_DIR", filepath.Join(tmp, "repos"))
	t.Setenv("KITTY_DB_PATH", filepath.Join(tmp, "test.db"))
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Cleanup(database.CloseDB)
	user := database.User{Username: "alice", SessionToken: "not-for-export"}
	if err := database.Register(&user); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	run, device := uuid.NewString(), uuid.NewString()
	var site database.Site
	checkpoint := func() {
		t.Helper()
		if err := database.GetDB().First(&site).Error; err != nil {
			t.Fatal(err)
		}
		if err := backup(t.Context(), site); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint()
	for i, body := range []string{"published", "unfinished\n\n"} {
		err := change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
			s.Source.Hedgewitch = &database.Hedgewitch{
				Project: "Journal entry", Run: run, Letters: 4321, Balance: 9,
				Art: "Moonrise", Colors: "Blackberry", Owned: []string{"Sage", "Blackberry"},
			}
			s.Source.WidgetReceipts = map[string]uint64{device: 1}
			r := database.Revision{Type: "post", ID: id, Title: "Writing", Path: "writing", Body: body}
			if err := s.Source.SaveDraft(r, uint64(i*2)); err != nil {
				return "", false, err
			}
			if i == 0 {
				return "Publish Writing", true, s.Source.Promote(id, false, time.Now().UTC())
			}
			return "Restore draft", false, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			var c database.Change
			if err := database.GetDB().Where("site_id=?", site.ID).First(&c).Error; err != nil {
				t.Fatal(err)
			}
			// Simulate a process exiting before SQLite acknowledges this commit.
			before, err := commit(t.Context(), site.Repository, c)
			if err != nil {
				t.Fatal(err)
			}
			checkpoint()
			if after, err := git(t.Context(), site.Repository, "", "rev-parse", "HEAD"); err != nil || after != before {
				t.Fatal("duplicated checkpoint", after, err)
			}
		} else {
			checkpoint()
		}
	}
	remote := filepath.Join(tmp, "remote.git")
	if err := exec.Command("git", "init", "--bare", "--initial-branch=main", remote).Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := git(t.Context(), site.Repository, "", "push", "--", remote, "HEAD:refs/heads/main"); err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Join(tmp, "checkout")
	if err := exec.Command("git", "clone", remote, checkout).Run(); err != nil {
		t.Fatal(err)
	}
	src, _, err := readSource(os.DirFS(checkout))
	if err != nil {
		t.Fatal(err)
	}
	if src.Entries[id].Draft.Body != "unfinished\n\n" || src.Entries[id].Live.Body != "published" {
		t.Fatal("wrong revisions")
	}
	if src.Hedgewitch == nil || src.Hedgewitch.Run != run || src.Hedgewitch.Letters != 4321 || src.WidgetReceipts != nil {
		t.Fatal("Git must preserve the manuscript but not device receipts")
	}
	output := filepath.Join(tmp, "output")
	if err := Command([]string{"build", checkout, output, "https://new.example"}); err != nil {
		t.Fatal(err)
	}
	database.CloseDB()
	static := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(output, "html"))))
	defer static.Close()
	res, err := http.Get(static.URL + "/writing/")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || !bytes.Contains(data, []byte(`href="https://new.example/writing/"`)) {
		t.Fatal("static server failed", err)
	}
	for _, name := range []string{"html/writing/index.html", "gemini/writing/index.gmi", "html/feed.xml"} {
		body, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Contains(body, []byte("published")) || strings.Contains(string(body), "unfinished") || bytes.Contains(body, []byte(run)) {
			t.Fatalf("%s: %v %s", name, err, body)
		}
	}
	other := database.User{Username: "bob", SessionToken: "different"}
	if err := database.Register(&other); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KITTY_REQUIRE_DATABASE", "true")
	if err := Command([]string{"restore", checkout, "bob"}); err != nil {
		t.Fatal(err)
	}
	var restored database.Site
	if err := database.GetDB().Where("user_id=?", other.ID).First(&restored).Error; err != nil {
		t.Fatal(err)
	}
	if got := restored.Source.Hedgewitch; got == nil || got.Colors != "Blackberry" || got.Balance != 9 || got.Art != "Moonrise" {
		t.Fatalf("lost widget state on restore: %+v", got)
	}
	if err := Command([]string{"restore", checkout, "bob"}); err == nil {
		t.Fatal("overwrote non-empty site")
	}
}

func TestRemovedImageHistory(t *testing.T) {
	t.Setenv("KITTY_HISTORY_DIR", t.TempDir())
	t.Setenv("KITTY_DB_PATH", filepath.Join(t.TempDir(), "test.db"))
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Cleanup(database.CloseDB)
	user := database.User{Username: "writer"}
	if err := database.Register(&user); err != nil {
		t.Fatal(err)
	}
	name := uuid.NewString() + ".webp"
	old := &database.Revision{Body: "![photo](/media/" + name + ")"}
	data := []byte("image bytes\n")
	if err := change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		return "Upload image", false, addMedia(tx, s, Tree{name: data})
	}); err != nil {
		t.Fatal(err)
	}
	if err := change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		s.Source.Media = nil
		return "Remove unused images", false, nil
	}); err != nil {
		t.Fatal(err)
	}
	var s database.Site
	db := database.GetDB()
	// The removal happened before even the upload snapshot reached Git.
	for range 3 {
		if err := db.First(&s).Error; err != nil {
			t.Fatal(err)
		}
		if err := backup(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	if media, err := loadMedia(db, s.ID); err != nil || len(media) != 0 {
		t.Fatalf("storage not reclaimed after snapshots drained: %v, %v", media, err)
	}
	images, err := historicalImages(t.Context(), &s, s.LastCommit, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := change(user.ID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
		return "Restore draft", false, addMedia(tx, current, images)
	}); err != nil {
		t.Fatal(err)
	}
	if media, err := loadMedia(db, s.ID); err != nil || !bytes.Equal(media[name], data) {
		t.Fatalf("image not recovered from history: %v, %v", media, err)
	}
}

func TestPhoneAndScreenshot(t *testing.T) {
	if _, err := exec.LookPath("magick"); err != nil {
		t.Skip("optional ImageMagick not installed")
	}
	t.Setenv("KITTY_IMAGE_SIDE", "72")
	for _, format := range []string{"heic", "png", "jpeg", "webp"} {
		t.Run(format, func(t *testing.T) {
			raw, err := exec.Command("magick", "-size", "120x90", "gradient:", "-set", "comment", "private location", format+":-").Output()
			if err != nil {
				t.Skipf("codec unavailable: %v", err)
			}
			data, err := optimize(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			check := exec.Command("magick", "webp:-", "-format", "%w %h", "info:")
			check.Stdin = bytes.NewReader(data)
			dim, err := check.Output()
			if err != nil || string(dim) != "72 54" || bytes.Contains(data, []byte("private location")) {
				t.Fatalf("unexpected image %s %v", dim, err)
			}
			name := uuid.NewString() + ".webp"
			src := database.NewSource("photos")
			src.Media = []string{name}
			files, err := sourceFiles(src, Tree{name: data})
			if err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			if err := writeFiles(root, files); err != nil {
				t.Fatal(err)
			}
			if _, _, err := readSource(os.DirFS(root)); err != nil {
				t.Fatal(err)
			}
		})
	}

}

func TestScheduledRestartAndFailedActivation(t *testing.T) {
	t.Setenv("KITTY_DB_PATH", filepath.Join(t.TempDir(), "db"))
	t.Setenv("KITTY_HISTORY_DIR", t.TempDir())
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Cleanup(database.CloseDB)
	user := database.User{Username: "test"}
	if err := database.Register(&user); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	now := time.Now().UTC()
	err := change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		r := database.Revision{ID: id, Type: "post", Title: "News", Path: "news", Body: "original", Published: now.Add(-time.Hour)}
		pinned := r
		pinned.Body = "scheduled copy"
		pinned.Published = now.Add(-time.Minute)
		draft := r
		draft.Body = "still private"
		draft.Updated = now
		s.Source.Entries[id] = &database.Entry{Live: &r, Draft: &draft, Scheduled: &pinned}
		return "Schedule", true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	stop := errors.New("staging failed")
	if err := db.Callback().Create().Before("gorm:create").Register("fail_files", func(tx *gorm.DB) {
		if tx.Statement.Table == "files" {
			tx.AddError(stop)
		}
	}); err != nil {
		t.Fatal(err)
	}
	err = change(user.ID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		return "Promote", true, s.Source.Promote(id, true, now)
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	database.CloseDB()
	t.Setenv("KITTY_REQUIRE_DATABASE", "true")
	read := func() string {
		t.Helper()
		var f database.File
		if err := database.GetDB().Where("name=?", "html/news/index.html").First(&f).Error; err != nil {
			t.Fatal(err)
		}
		return string(f.Data)
	}
	if !strings.Contains(read(), "original") {
		t.Fatal("previous site lost")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); Workers(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(8 * time.Second)
	for !strings.Contains(read(), "scheduled copy") {
		if time.Now().After(deadline) {
			t.Fatal("scheduled publication not recovered")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var s database.Site
	if err := database.GetDB().First(&s).Error; err != nil || s.NextPublish != nil || s.Source.Entries[id].Draft.Body != "still private" || strings.Contains(read(), "still private") {
		t.Fatal("wrong revisions after restart", err)
	}
}

func TestPublishedMediaAndArchives(t *testing.T) {
	src := database.NewSource("photos")
	photo, private := uuid.NewString()+".webp", uuid.NewString()+".webp"
	for i := 0; i < 51; i++ {
		id := uuid.NewString()
		r := database.Revision{ID: id, Type: "post", Title: fmt.Sprint(i), Path: fmt.Sprintf("nested/photo%d", i), Published: time.Unix(int64(i), 0)}
		if i == 0 {
			r.Body = "![photo](/media/" + photo + ") `![example](/media/" + private + ")`"
		}
		src.Entries[id] = &database.Entry{Live: &r}
	}
	out, err := build(src, Tree{photo: {1}, private: {2}}, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"html/", "gemini/"} {
		if out[prefix+"media/"+photo] == nil || out[prefix+"media/"+private] != nil {
			t.Fatal(prefix, "incorrect media visibility")
		}
	}
	if !bytes.Contains(out["html/archive/2/index.html"], []byte("/nested/photo0/")) || !bytes.Contains(out["html/feed.xml"], []byte("https://example.com/media/"+photo)) {
		t.Fatal("missing archive or absolute RSS URL")
	}
}

func BenchmarkBuildSite(b *testing.B) {
	src := database.NewSource("writing")
	for i := range 2000 {
		id := uuid.NewString()
		src.Entries[id] = &database.Entry{Live: &database.Revision{ID: id, Path: fmt.Sprintf("notes/%d", i), Title: "An entry", Type: "post", Body: strings.Repeat("Some *words* about writing. ", 40)}}
	}
	for b.Loop() {
		if _, err := build(src, nil, "https://example.com", nil); err != nil {
			b.Fatal(err)
		}
	}
}
