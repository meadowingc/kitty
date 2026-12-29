package site

import (
	"context"
	"errors"
	"kitty/database"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Public service keys, verified against https://api.github.com/meta and
// https://docs.codeberg.org/security/ssh-fingerprint/. Never trust first use.
const providerKeys = `github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
codeberg.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIVIC02vnjFyL+I4RHfvIGNtOgJMe769VTF1VR4EB3ZB
`

func prepareMirror(ctx context.Context, repository string) (string, error) {
	dir := repoPath(repository)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	temp, err := os.MkdirTemp(dir, "key-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(temp)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Install complete files without replacing an operator's keys or racing another tab.
	for _, name := range []string{"known_hosts", "deploy_key"} {
		dest := filepath.Join(dir, name)
		if info, err := os.Lstat(dest); err == nil {
			if !info.Mode().IsRegular() || info.Size() == 0 {
				return "", errors.New("invalid mirror configuration")
			}
			continue
		} else if !os.IsNotExist(err) {
			return "", err
		}
		src := filepath.Join(temp, name)
		if name == "known_hosts" {
			err = os.WriteFile(src, []byte(providerKeys), 0600)
		} else {
			err = exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-C", "Kitty site backup", "-N", "", "-f", src).Run()
		}
		if err != nil {
			return "", err
		}
		if err := os.Link(src, dest); err != nil && !os.IsExist(err) {
			return "", err
		}
	}
	key, err := exec.CommandContext(ctx, "ssh-keygen", "-y", "-P", "", "-f", filepath.Join(dir, "deploy_key")).Output()
	return strings.TrimSpace(string(key)), err
}

func mirrorKey(w http.ResponseWriter, r *http.Request) {
	s := ownSite(w, r)
	if s == nil {
		return
	}
	if !allowedRemote(strings.TrimSpace(r.PostFormValue("remote"))) {
		http.Error(w, "Use the SSH URL of a repository on an allowed host.", http.StatusBadRequest)
		return
	}
	key, err := prepareMirror(r.Context(), s.Repository)
	if err != nil {
		http.Error(w, "Could not prepare the deploy key. Ask the operator to check SSH and history storage.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": key})
}

func testMirror(ctx context.Context, s *database.Site, remote string) error {
	if s.LastCommit == "" {
		return errors.New("waiting for your first local snapshot; retry shortly")
	}
	if _, err := prepareMirror(ctx, s.Repository); err != nil {
		return errors.New("could not prepare the deploy key")
	}
	if _, err := git(ctx, s.Repository, "", "push", "--dry-run", "--", remote, s.LastCommit+":refs/heads/main"); err != nil {
		return errors.New("connection test failed; check the SSH URL, deploy key write access and repository history. Your backup settings have not changed")
	}
	return nil
}
