package database

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestLegacyDatabaseRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("create table posts(title text)"); err != nil {
		t.Fatal(err)
	}
	if _, err = openDatabase(path, false); err == nil {
		t.Fatal("opened legacy database")
	}
	var count int
	if err = db.QueryRow(`select count(*) from sqlite_master where type='table'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy state modified: %d %v", count, err)
	}
}

func TestScheduledCopyDoesNotPublishEdits(t *testing.T) {
	s := NewSource("test")
	r := Revision{ID: uuid.NewString(), Type: "post", Path: "one", Title: "First"}
	if err := s.SaveDraft(r, 0); err != nil {
		t.Fatal(err)
	}
	e := s.Entries[r.ID]
	pinned := *e.Draft
	now := time.Now()
	pinned.Published = now.Add(time.Hour)
	e.Scheduled = &pinned
	r.Title = "Private"
	if !errors.Is(s.SaveDraft(r, 0), ErrConflict) {
		t.Fatal("stale save")
	}
	if err := s.SaveDraft(r, 1); err != nil {
		t.Fatal(err)
	}
	if s.Promote(r.ID, true, now) == nil || e.Live != nil {
		t.Fatal("published early")
	}
	if err := s.Promote(r.ID, true, pinned.Published); err != nil || e.Live.Title != "First" || e.Draft.Title != "Private" {
		t.Fatal(err, e)
	}
}
