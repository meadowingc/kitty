package site

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"kitty/database"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

func repoPath(repository string) string {
	dir := os.Getenv("KITTY_HISTORY_DIR")
	if dir == "" {
		dir = "kitty-history"
	}
	return filepath.Join(dir, repository+".git")
}

func git(ctx context.Context, repository string, work string, args ...string) (string, error) {
	if repository == "" {
		return "", errors.New("missing repository identity")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	dir, err := filepath.Abs(repoPath(repository))
	if err != nil {
		return "", err
	}
	cmd := gitCommand(ctx, dir, args...)
	if work != "" {
		cmd.Env = append(cmd.Env, "GIT_WORK_TREE="+work, "GIT_INDEX_FILE="+filepath.Join(filepath.Dir(work), "index"))
		cmd.Dir = work
	}
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s failed: %w", args[0], err)
	}
	if args[0] == "show" {
		return string(out), nil
	}
	return strings.TrimSpace(string(out)), nil
}

func gitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GIT_DIR=" + dir, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=Kitty", "GIT_AUTHOR_EMAIL=kitty@localhost", "GIT_COMMITTER_NAME=Kitty", "GIT_COMMITTER_EMAIL=kitty@localhost",
		"KITTY_REPO=" + dir, `GIT_SSH_COMMAND=ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=10 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile="$KITTY_REPO/known_hosts" -i "$KITTY_REPO/deploy_key"`}
	return cmd
}

func commit(ctx context.Context, id string, c database.Change) (string, error) {
	if id == "" {
		return "", errors.New("missing repository identity")
	}
	if err := os.MkdirAll(repoPath(id), 0700); err != nil {
		return "", err
	}
	if _, err := git(ctx, id, "", "init", "--bare", "--initial-branch=main"); err != nil {
		return "", err
	}
	media, err := loadMedia(database.GetDB(), c.SiteID)
	if err != nil {
		return "", err
	}
	files, err := sourceFiles(c.Source, media)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "kitty-checkpoint-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	work := filepath.Join(tmp, "tree")
	if err := os.Mkdir(work, 0700); err != nil {
		return "", err
	}
	if err := writeFiles(work, files); err != nil {
		return "", err
	}
	if _, err := git(ctx, id, work, "add", "-A", "--", "."); err != nil {
		return "", err
	}
	tree, err := git(ctx, id, work, "write-tree")
	if err != nil {
		return "", err
	}
	// A crash after commit but before acknowledging the queue is safe to retry.
	if last, _ := git(ctx, id, "", "rev-parse", "HEAD^{tree}"); last != tree {
		message := strings.Join(strings.Fields(c.Message), " ")
		if _, err := git(ctx, id, work, "commit", "-m", message); err != nil {
			return "", err
		}
	}
	return git(ctx, id, "", "rev-parse", "HEAD")
}

var remoteRE = regexp.MustCompile(`^git@([a-z0-9.-]+):[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)+$`)

func allowedRemote(remote string) bool {
	m := remoteRE.FindStringSubmatch(remote)
	return m != nil && !strings.Contains(remote, "..") && slices.Contains(strings.Split(os.Getenv("KITTY_GIT_HOSTS"), ","), m[1])
}

func backupSettings(r *http.Request, s *database.Site) error {
	remote := strings.TrimSpace(r.PostFormValue("remote"))
	if r.PostFormValue("action") == "disconnect" {
		remote = ""
	}
	if remote != "" && (!allowedRemote(remote) || s.Remote != remote && r.FormValue("ack") != "on") {
		return errors.New("confirm draft sharing and use git@host:owner/repo.git on an operator-approved host")
	}
	if remote != "" {
		if err := testMirror(r.Context(), s, remote); err != nil {
			return err
		}
	}
	fields := map[string]any{"remote": remote, "backup_error": "", "retry_at": time.Time{}}
	if s.Remote != remote {
		fields["last_push"] = ""
	}
	res := database.ActiveSites(database.GetDB()).Model(s).Where("remote=?", s.Remote).Updates(fields)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return database.ErrConflict
	}
	return nil
}

func backup(ctx context.Context, s database.Site) error {
	db := database.GetDB()
	var c database.Change
	res := db.Where("site_id=?", s.ID).Order("id").Limit(1).Find(&c)
	if res.Error != nil {
		return res.Error
	}
	if c.ID != 0 && !c.Ready.After(time.Now()) {
		if s.LastCommit != "" {
			if _, err := git(ctx, s.Repository, "", "merge-base", "--is-ancestor", s.LastCommit, "HEAD"); err != nil {
				return errors.New("local history unavailable; check repository storage before retrying")
			}
		}
		hash, err := commit(ctx, s.Repository, c)
		if err != nil {
			return err
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			fields := map[string]any{"last_commit": hash}
			if s.Remote == "" {
				fields["backup_error"] = ""
			}
			if err := tx.Model(&s).Updates(fields).Error; err != nil {
				return err
			}
			if err := tx.Delete(&c).Error; err != nil {
				return err
			}
			return pruneMedia(tx, s.ID)
		}); err != nil {
			return err
		}
		s.LastCommit = hash
	}
	if s.Remote == "" || s.LastCommit == "" || s.LastCommit == s.LastPush || s.RetryAt.After(time.Now()) {
		return nil
	}
	// A writer may have changed or disconnected the remote while Git was busy.
	var current database.Site
	if err := database.ActiveSites(db).Select("remote").First(&current, s.ID).Error; err != nil {
		return err
	}
	if s.Remote != current.Remote {
		return nil
	}
	if !allowedRemote(s.Remote) {
		return errors.New("remote host not enabled")
	}
	for _, name := range []string{"deploy_key", "known_hosts"} {
		info, err := os.Stat(filepath.Join(repoPath(s.Repository), name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("open backup settings to prepare the deploy key and retry")
		}
	}
	if _, err := git(ctx, s.Repository, "", "push", "--", s.Remote, s.LastCommit+":refs/heads/main"); err != nil {
		return errors.New("push failed; check the remote, history and deploy key")
	}
	return db.Model(&s).Where("remote=?", s.Remote).Updates(map[string]any{"last_push": s.LastCommit, "backup_error": ""}).Error
}

func Workers(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Go(func() { backupWorker(ctx) })
	workers.Go(func() { domainWorker(ctx) })
	defer workers.Wait()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var sites []database.Site
		if err := database.ActiveSites(database.GetDB()).Where("next_publish<=?", time.Now().UTC()).Find(&sites).Error; err != nil {
			log.Print(err)
			continue
		}
		for _, s := range sites {
			if ctx.Err() != nil {
				return
			}
			for id, e := range s.Source.Entries {
				if e.Scheduled == nil || e.Scheduled.Published.After(time.Now()) {
					continue
				}
				err := change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
					if err := promote(&current.Source, id, true, time.Now().UTC()); err != nil {
						return "", false, err
					}
					return "Publish scheduled: " + e.Scheduled.Title, true, nil
				})
				if err != nil {
					log.Printf("scheduled publication for site %d: %v", s.ID, err)
				}
			}
		}
	}
}

func backupWorker(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		var sites []database.Site
		err := database.ActiveSites(database.GetDB()).Omit("source").Where(`(EXISTS (SELECT 1 FROM changes WHERE changes.site_id=sites.id AND ready<=?) OR (remote<>'' AND last_commit<>last_push AND retry_at<=?))`, time.Now(), time.Now()).Find(&sites).Error
		if err != nil {
			log.Print(err)
		}
		var batch sync.WaitGroup
		slots := make(chan struct{}, 4)
		for _, s := range sites {
			if ctx.Err() != nil {
				break
			}
			slots <- struct{}{}
			batch.Go(func() {
				defer func() { <-slots }()
				if err := backup(ctx, s); err != nil && ctx.Err() == nil {
					log.Printf("site %d: %v", s.ID, err)
					database.GetDB().Model(&s).Where("remote=?", s.Remote).Updates(map[string]any{"backup_error": err.Error(), "retry_at": time.Now().Add(time.Minute)})
				}
			})
		}
		batch.Wait()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

var hashRE = regexp.MustCompile(`^[a-f0-9]{40}$`)

type checkpoint struct {
	Hash, Title string
	Date        time.Time
	File        string
}

type revisionFile struct{ Path, Label string }
type diffLine struct{ Class, Text string }

func historyFile(name string, entries map[string]*database.Entry) revisionFile {
	dir, path, _ := strings.Cut(name, "/")
	label := map[string]string{"entries": "Published", "scheduled": "Scheduled", "drafts": "Draft", "trash": "Trash"}[dir]
	title := strings.TrimSuffix(path, ".md")
	if id, ok := strings.CutPrefix(title, "_"); ok {
		title = fmt.Sprintf("Untitled (%.8s)", id)
		if entry := entries[id]; entry != nil && entry.Current().Title != "" {
			title = entry.Current().Title
		}
	}
	return revisionFile{name, label + " · " + title}
}

func snapshotTitle(message string) string {
	action, title, ok := strings.Cut(message, ":")
	if !ok {
		return message
	}
	if label := map[string]string{
		"publish": "Published", "unpublish": "Unpublished", "schedule": "Scheduled",
		"cancel": "Canceled publication", "trash": "Moved to trash", "restore": "Restored",
		"Edit draft": "Edited draft", "Restore draft": "Restored draft", "Publish scheduled": "Published on schedule",
	}[action]; label != "" {
		action = label
	}
	if title = strings.TrimSpace(title); title == "" {
		title = "Untitled"
	}
	return action + ": " + title
}

func parseCheckpoint(line string) checkpoint {
	hash, rest, _ := strings.Cut(line, " ")
	date, title, _ := strings.Cut(rest, " ")
	when, _ := time.Parse(time.RFC3339, date)
	return checkpoint{Hash: hash, Title: snapshotTitle(title), Date: when.UTC()}
}

// File names change on first publication, renames and trash. Match the stable
// front matter ID of each changed blob, not a path or a Git rename heuristic.
func entryHistory(ctx context.Context, s *database.Site, id string) ([]checkpoint, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	log, err := git(ctx, s.Repository, "", "log", "--format=@%H %cI %s", "--name-only", "--diff-filter=AM", "--no-renames", s.LastCommit, "--", "entries", "drafts", "scheduled", "trash")
	if err != nil {
		return nil, err
	}
	dir, err := filepath.Abs(repoPath(s.Repository))
	if err != nil {
		return nil, err
	}
	cmd := gitCommand(ctx, dir, "cat-file", "--batch")
	var requests strings.Builder
	var candidates []checkpoint
	var c checkpoint
	for line := range strings.SplitSeq(log, "\n") {
		if strings.HasPrefix(line, "@") {
			c = parseCheckpoint(line[1:])
		} else if strings.HasSuffix(line, ".md") {
			c.File = line
			candidates = append(candidates, c)
			fmt.Fprintf(&requests, "%s:%s\n", c.Hash, line)
		}
	}
	cmd.Stdin = strings.NewReader(requests.String())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	reader := bufio.NewReader(stdout)
	var matches []checkpoint
	for _, candidate := range candidates {
		header, err := reader.ReadString('\n')
		fields := strings.Fields(header)
		if err != nil || len(fields) != 3 || fields[1] != "blob" {
			return nil, errors.New("cannot read snapshot")
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return nil, errors.New("invalid snapshot size")
		}
		prefix := make([]byte, min(size, 64))
		if _, err := io.ReadFull(reader, prefix); err != nil {
			return nil, err
		}
		if _, err := io.CopyN(io.Discard, reader, size-int64(len(prefix))+1); err != nil {
			return nil, err
		}
		if strings.HasPrefix(string(prefix), "---\nid: "+id+"\n") {
			matches = append(matches, candidate)
			if len(matches) == 100 {
				break
			}
		}
	}
	return matches, nil
}

func history(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	var pending int64
	if err := database.GetDB().Model(&database.Change{}).Where("site_id=?", s.ID).Count(&pending).Error; err != nil {
		http.Error(w, "Cannot read snapshot status", http.StatusInternalServerError)
		return
	}
	data := map[string]any{"Site": s, "Hash": "", "Pending": pending > 0}
	if id := r.URL.Query().Get("entry"); id != "" {
		e := s.Source.Entries[id]
		if e == nil {
			http.NotFound(w, r)
			return
		}
		data["EntryID"], data["EntryTitle"], data["Version"] = id, e.Current().Title, e.Version
		var commits []checkpoint
		var err error
		if s.LastCommit != "" {
			commits, err = entryHistory(r.Context(), s, id)
			if err != nil {
				http.Error(w, "Cannot read entry history", http.StatusInternalServerError)
				return
			}
		}
		data["Commits"] = commits
		if hash := r.URL.Query().Get("commit"); hash != "" {
			for _, c := range commits {
				if c.Hash == hash && c.File == r.URL.Query().Get("file") {
					content, err := git(r.Context(), s.Repository, "", "show", hash+":"+c.File)
					if err != nil {
						http.NotFound(w, r)
						return
					}
					_, body, _ := strings.Cut(content, "\n---\n")
					data["Selected"], data["Hash"], data["Body"], data["File"] = c.Title, hash, body, c.File
					break
				}
			}
			if data["Hash"] == "" {
				http.NotFound(w, r)
				return
			}
		}
		RenderTemplate(w, r, "dashboard/history", data)
		return
	}
	if s.LastCommit != "" {
		out, err := git(r.Context(), s.Repository, "", "log", "--format=%H %cI %s", "-100")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var commits []checkpoint
		for _, line := range strings.Split(out, "\n") {
			c := parseCheckpoint(line)
			commits = append(commits, c)
			if c.Hash == r.URL.Query().Get("commit") {
				data["Selected"] = c.Title
			}
		}
		data["Commits"] = commits
		if hash := r.URL.Query().Get("commit"); hashRE.MatchString(hash) {
			diff, err := git(r.Context(), s.Repository, "", "show", "--format=", "--no-ext-diff", hash, "--", "entries", "drafts", "scheduled", "trash", "kitty.yaml", "snippets", "assets/site.js")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			var lines []diffLine
			var changed []revisionFile
			paths := map[string]bool{}
			for _, line := range strings.Split(diff, "\n") {
				switch {
				case strings.HasPrefix(line, "+++ b/"):
					name := strings.TrimPrefix(line, "+++ b/")
					if strings.HasSuffix(name, ".md") {
						changed = append(changed, historyFile(name, s.Source.Entries))
						paths[name] = true
					}
					lines = append(lines, diffLine{"filename", name})
				case strings.HasPrefix(line, "--- "), strings.HasPrefix(line, "+++ "):
				case strings.HasPrefix(line, "+"):
					lines = append(lines, diffLine{"added", line})
				case strings.HasPrefix(line, "-"):
					lines = append(lines, diffLine{"removed", line})
				}
			}
			files, err := git(r.Context(), s.Repository, "", "ls-tree", "-r", "--name-only", hash, "--", "entries", "drafts", "scheduled", "trash")
			if err == nil && files != "" {
				for _, name := range strings.Split(files, "\n") {
					if !paths[name] {
						changed = append(changed, historyFile(name, s.Source.Entries))
					}
				}
				data["Files"] = changed
			}
			data["Lines"], data["Hash"] = lines, hash
		}
	}
	RenderTemplate(w, r, "dashboard/history", data)
}

func historicalImages(ctx context.Context, s *database.Site, hash string, r *database.Revision) (Tree, error) {
	missing := revisionImages(r)
	for _, name := range s.Source.Media {
		delete(missing, name)
	}
	if len(missing) == 0 {
		return nil, nil
	}
	paths, err := git(ctx, s.Repository, "", "ls-tree", "-r", "--name-only", hash, "--", "media")
	if err != nil {
		return nil, err
	}
	images := Tree{}
	remaining := limit("MEDIA_BYTES", 250<<20)
	for path := range strings.SplitSeq(paths, "\n") {
		name := strings.TrimPrefix(path, "media/")
		if !missing[name] {
			continue
		}
		data, err := git(ctx, s.Repository, "", "show", hash+":"+path)
		if err != nil {
			return nil, err
		}
		remaining -= len(data)
		if remaining < 0 {
			return nil, errors.New("site storage quota reached")
		}
		images[name] = []byte(data)
	}
	return images, nil
}

func restoreRevision(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	hash, file := r.FormValue("hash"), r.FormValue("file")
	if !hashRE.MatchString(hash) || !regexp.MustCompile(`^(entries|drafts|scheduled|trash)/[a-z0-9/_-]+\.md$`).MatchString(file) {
		http.Error(w, "Invalid revision", http.StatusBadRequest)
		return
	}
	content, err := git(r.Context(), s.Repository, "", "show", hash+":"+file)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	header, body, ok := strings.Cut(strings.TrimPrefix(content, "---\n"), "\n---\n")
	var fm frontMatter
	if !ok || yaml.Unmarshal([]byte(header), &fm) != nil {
		http.Error(w, "Invalid source", http.StatusBadRequest)
		return
	}
	fm.Body = body
	fm.Published = time.Time{}
	// Read the snapshot before taking SQLite's write lock.
	images, err := historicalImages(r.Context(), s, hash, &fm.Revision)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	err = change(s.UserID, func(tx *gorm.DB, current *database.Site) (string, bool, error) {
		var version uint64
		if e := current.Source.Entries[fm.ID]; e != nil {
			version = e.Version
			if id := r.FormValue("entry"); id != "" && (id != fm.ID || r.FormValue("version") != strconv.FormatUint(version, 10)) {
				return "", false, database.ErrConflict
			}
			e.Trashed = false
		}
		if !slices.Equal(s.Source.Media, current.Source.Media) {
			return "", false, database.ErrConflict
		}
		if err := addMedia(tx, current, images); err != nil {
			return "", false, err
		}
		return "Restore draft: " + fm.Title, false, current.Source.SaveDraft(fm.Revision, version)
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/dashboard/entry/"+fm.ID, http.StatusSeeOther)
}
