package site

import (
	"context"
	"io/fs"
	"kitty/constants"
	"kitty/database"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/httprate"
	"github.com/gorilla/csrf"
)

// RealIPMiddleware extracts the client's real IP address from the
// X-Forwarded-For header and sets it on the request's RemoteAddr field. Useful
// for when the app is running behind a reverse proxy
func RealIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// This assumes the first IP in the X-Forwarded-For list is the client's real IP
			// This may need to be adjusted depending on your reverse proxy setup
			i := strings.Index(xff, ", ")
			if i == -1 {
				i = len(xff)
			}
			r.RemoteAddr = xff[:i]
		}
		next.ServeHTTP(w, r)
	})
}

func TryPutUserInContextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// try to set admin user into context
		cookie, err := r.Cookie(string(AuthenticatedUserTokenCookieName))
		if err != nil || cookie.Value == "" {
			next.ServeHTTP(w, r)
			return
		}

		// Validate the token and retrieve the corresponding user
		var user database.User
		result := database.ActiveUsers(database.GetDB()).Joins("JOIN logins ON logins.user_id = users.id").
			Where("logins.digest = ? AND logins.expires_at > ?", database.TokenDigest(cookie.Value), time.Now().UTC()).First(&user)
		if result.Error != nil {
			// Clear the invalid cookie
			http.SetCookie(w, &http.Cookie{
				Name:     string(AuthenticatedUserTokenCookieName),
				Value:    "",
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				Secure:   !constants.DEBUG_MODE,
				SameSite: http.SameSiteLaxMode,
			})
			next.ServeHTTP(w, r)
			return
		}

		// Store the admin user in the context
		ctx := context.WithValue(r.Context(), AuthenticatedUserCookieName, &user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func AuthProtectedMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// if logout then just continue
		if r.URL.Path == "/logout" {
			next.ServeHTTP(w, r)
			return
		}

		// check context for user
		adminUser := getSignedInUserOrNil(r)
		if adminUser == nil {
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
			return
		}

		// try to set admin user into context
		cookie, err := r.Cookie(string(AuthenticatedUserTokenCookieName))
		if err != nil || cookie.Value == "" {
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
			return
		}

		// otherwise, continue to the next handler
		next.ServeHTTP(w, r)
	})
}

// PlaintextCSRFMiddleware marks plaintext (non-TLS) requests so gorilla/csrf
// uses http scheme when performing same-origin comparison, avoiding
// false 'origin invalid' on local development over http.
func PlaintextCSRFMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			r = csrf.PlaintextHTTPRequest(r)
		}
		next.ServeHTTP(w, r)
	})
}

type assetBaseKey struct{}

// Serve app assets before the session and CSRF middleware. Only clean releases
// have immutable URLs. Keep unversioned links working for older pages.
func Assets(revision string) func(http.Handler) http.Handler {
	base := "/assets/" + revision + "/"
	immutable := regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(revision)
	// A single offline installation requests the entire editor bundle. Keep
	// static file requests out of the writer's autosave and sign-in budget.
	files := httprate.LimitByIP(600, time.Minute)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, versioned := strings.CutPrefix(r.URL.Path, base)
		if !versioned {
			name = strings.TrimPrefix(name, "/assets/")
		}
		w.Header().Set("Cache-Control", "no-cache")
		if !fs.ValidPath(name) || (r.Method != "GET" && r.Method != "HEAD") {
			http.NotFound(w, r)
			return
		}
		file, err := os.Open("assets/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		if versioned && immutable {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(w, r, name, info.ModTime(), file)
	}))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				files.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), assetBaseKey{}, base)))
		})
	}
}

// Dashboard responses include private JSON, media and downloads as well as HTML.
func NoCacheForHTML(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		w.Header().Add("Vary", "Cookie")
		next.ServeHTTP(w, r)
	})
}
