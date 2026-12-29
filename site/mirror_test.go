package site

import (
	"kitty/database"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelfServiceMirror(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KITTY_DB_PATH", filepath.Join(dir, "sites.db"))
	t.Setenv("KITTY_HISTORY_DIR", dir)
	t.Setenv("KITTY_GIT_HOSTS", "github.com")
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Cleanup(database.CloseDB)
	if err := database.Register(&database.User{Username: "author"}); err != nil {
		t.Fatal(err)
	}
	db := database.GetDB()
	var s database.Site
	load := func() {
		if err := db.First(&s).Error; err != nil {
			t.Fatal(err)
		}
	}
	load()
	ctx := t.Context()
	if err := backup(ctx, s); err != nil {
		t.Fatal(err)
	}
	load()
	key, err := prepareMirror(ctx, s.Repository)
	if err != nil || !strings.HasPrefix(key, "ssh-ed25519 ") {
		t.Fatalf("prepare: %v", err)
	}
	if again, err := prepareMirror(ctx, s.Repository); err != nil || again != key {
		t.Fatal("replaced deploy key", err)
	}
	if other, err := prepareMirror(ctx, "other"); err != nil || other == key {
		t.Fatal("sites shared a deploy key", err)
	}
	if info, err := os.Stat(filepath.Join(repoPath(s.Repository), "deploy_key")); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("private key permissions", err)
	}
	// Replace only the SSH transport; Git still negotiates and pushes real objects.
	dest := filepath.Join(dir, "mirror.git")
	if err := exec.Command("git", "init", "--bare", "--initial-branch=main", dest).Run(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	transport := filepath.Join(dir, "ssh")
	if err := os.WriteFile(transport, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/dashboard/backup", nil)
	req.PostForm = url.Values{"remote": {"git@github.com:author/backup.git"}, "ack": {"on"}}
	req.Form = req.PostForm
	if err := backupSettings(req, &s); err == nil {
		t.Fatal("enabled unreachable mirror")
	}
	load()
	if s.Remote != "" {
		t.Fatal("failed connection changed remote")
	}
	if err := os.WriteFile(transport, []byte("#!/bin/sh\nexec git-receive-pack \"$(dirname \"$0\")/mirror.git\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := backupSettings(req, &s); err != nil {
		t.Fatal(err)
	}
	if exec.Command("git", "--git-dir", dest, "rev-parse", "--verify", "HEAD").Run() == nil {
		t.Fatal("test pushed private content")
	}
	load()
	if err := backup(ctx, s); err != nil {
		t.Fatal(err)
	}
	load()
	head, err := exec.Command("git", "--git-dir", dest, "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != s.LastCommit || s.LastPush != s.LastCommit {
		t.Fatal("mirror not confirmed", err)
	}
}
