package site

import (
	"context"
	"errors"
	"fmt"
	"kitty/database"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Command operates on explicit local directories, never on a remote checkout.
func Command(args []string) error {
	if len(args) == 1 && args[0] == "check" {
		return checkInstall()
	}
	if len(args) == 1 && args[0] == "init" {
		path := os.Getenv("KITTY_DB_PATH")
		if val := os.Getenv("KITTY_REQUIRE_DATABASE"); val != "" && val != "false" {
			return errors.New("set KITTY_REQUIRE_DATABASE=false only while initializing")
		}
		if path == "" {
			return errors.New("set KITTY_DB_PATH to a new file")
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		database.GetDB()
		database.CloseDB()
		return nil
	}
	if !(len(args) == 4 && args[0] == "build" || len(args) == 3 && args[0] == "restore") {
		return errors.New("usage: kitty init | kitty check | kitty build SOURCE NEW_DIRECTORY ORIGIN | kitty restore SOURCE EMPTY_SITE_HANDLE")
	}
	root, err := os.OpenRoot(args[1])
	if err != nil {
		return err
	}
	defer root.Close()
	src, media, err := readSource(root.FS())
	if err != nil {
		return err
	}
	if args[0] == "build" {
		origin := strings.TrimRight(args[3], "/")
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || u.Path != "" || u.Scheme != "https" && u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("expected an HTTP(S) origin")
		}
		refs := localReferences(src, origin, origin)
		out, err := build(src, media, origin, refs)
		if err != nil {
			return err
		}
		if err := os.Mkdir(args[2], 0755); err != nil {
			return err
		}
		return writeFiles(args[2], out)
	}
	if os.Getenv("KITTY_REQUIRE_DATABASE") != "true" {
		return errors.New("restore requires KITTY_REQUIRE_DATABASE=true and an existing sites database")
	}
	defer database.CloseDB()
	var site database.Site
	if err := database.GetDB().Where("handle=?", args[2]).First(&site).Error; err != nil {
		return err
	}

	return restoreSite(site.UserID, src, media)
}

func checkInstall() error {
	if os.Getenv("KITTY_REQUIRE_DATABASE") != "true" || os.Getenv("KITTY_DB_PATH") == "" || os.Getenv("KITTY_HISTORY_DIR") == "" {
		return errors.New("set KITTY_REQUIRE_DATABASE=true and explicit KITTY_DB_PATH and KITTY_HISTORY_DIR")
	}
	if len(os.Getenv("CSRF_AUTH_KEY")) < 32 || os.Getenv("CSRF_AUTH_KEY") == "REPLACE_WITH_BASE64_32_BYTE_SECRET" {
		return errors.New("set a random CSRF_AUTH_KEY")
	}
	db := database.GetDB()
	defer database.CloseDB()
	var result string
	if err := db.Raw("PRAGMA quick_check").Scan(&result).Error; err != nil || result != "ok" {
		return errors.New("SQLite quick_check failed")
	}
	tmp, err := os.MkdirTemp(os.Getenv("KITTY_HISTORY_DIR"), "check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "git", "init", "--bare", "--initial-branch=main", tmp).Run(); err != nil {
		return fmt.Errorf("initializing Git history: %w", err)
	}
	if os.Getenv("KITTY_GIT_HOSTS") != "" {
		for _, tool := range []string{"ssh", "ssh-keygen"} {
			if _, err := exec.LookPath(tool); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{
		"assets/kitty.svg", "assets/icons.svg", "assets/reading.svg", "assets/workspace-day.svg", "assets/workspace-night.svg",
		"assets/kitty.webmanifest", "assets/kitty-192.png", "assets/kitty-512.png",
		"assets/fonts/DepartureMono-Regular.woff2", "assets/fonts/DepartureMono-LICENSE.txt",
		"assets/css/main.css", "assets/css/studio.css", "assets/css/workspace.css",
		"assets/js/overtype.min.js", "assets/js/editor.js", "assets/js/formatting.js", "assets/js/passkeys.js",
		"assets/js/highlight.js", "assets/js/wiki.js", "assets/js/workspace.js",
		"assets/js/widgets.js", "assets/js/progress.js", "assets/js/hedgewitch.js", "assets/js/moon.js", "assets/js/vignette.js",
		"assets/css/widget.css", "assets/css/hedgewitch.css",
		"assets/js/worker.js", "assets/js/library.js", "assets/js/sync.js", "assets/js/media.js",
		"templates/layout.html", "templates/demo.html", "templates/dashboard/editor.html",
		"templates/dashboard/admin.html", "templates/dashboard/settings.html",
		"templates/dashboard/offline.html", "templates/dashboard/dashboard.html",
	} {
		if info, err := os.Stat(name); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("missing release file: %s", name)
		}
	}
	if uploadsEnabled() {
		for _, format := range []string{"heic", "jpeg", "png", "webp"} {
			raw, err := exec.CommandContext(ctx, "magick", "-size", "32x24", "gradient:", format+":-").Output()
			if err != nil {
				return fmt.Errorf("checking ImageMagick %s: %w", format, err)
			}
			if _, err = optimize(ctx, raw); err != nil {
				return fmt.Errorf("optimizing %s: %w", format, err)
			}
		}
	}
	return nil
}

func restoreSite(userID uint, src database.Source, media Tree) error {
	return change(userID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
		if len(s.Source.Entries) > 0 || len(s.Source.Media) > 0 || s.Source.Hedgewitch != nil || s.Remote != "" {
			return "", false, errors.New("restore requires an empty site with no remote")
		}
		for k, v := range media {
			if err := tx.Create(&database.Media{SiteID: s.ID, Name: k, Data: v}).Error; err != nil {
				return "", false, err
			}
		}
		s.Source = src
		return "Restore site", true, nil
	})
}

func writeFiles(dir string, files Tree) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for name, data := range files {
		if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
			return err
		}
		if err := root.WriteFile(name, data, 0644); err != nil {
			return err
		}
	}
	return nil
}
