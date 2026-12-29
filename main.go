package main

import (
	"context"
	"fmt"
	"kitty/constants"
	"kitty/site"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fatih/color"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
	"github.com/gorilla/csrf"
	"github.com/joho/godotenv"
)

func main() {
	// Load .env file if present (non-fatal if missing)
	if err := godotenv.Load(); err != nil && !os.IsNotExist(err) {
		log.Fatalf("Loading .env: %v", err)
	}
	if len(os.Args) > 1 {
		if err := site.Command(os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func initRouter() http.Handler {

	r := chi.NewRouter()

	r.Use(site.RealIPMiddleware)
	r.Use(Logger)
	r.Use(httprate.LimitByIP(180, time.Minute))
	r.Use(site.LimitBody)

	if constants.DEBUG_MODE {
		r.Use(site.PlaintextCSRFMiddleware) // mark plaintext requests before CSRF middleware
	}

	csrfKey := os.Getenv("CSRF_AUTH_KEY")
	if csrfKey == "" {
		log.Fatal("CSRF_AUTH_KEY not set. Provide a 32+ byte secret via environment or .env file.\nExample (bash): echo CSRF_AUTH_KEY=$(openssl rand -base64 32) >> .env")
	}
	csrfMiddleware := csrf.Protect([]byte(csrfKey),
		csrf.ErrorHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if constants.DEBUG_MODE {
				log.Printf("CSRF failure: %v host=%s referer=%s origin=%s xfp=%s", csrf.FailureReason(r), r.Host, r.Referer(), r.Header.Get("Origin"), r.Header.Get("X-Forwarded-Proto"))
			}
			http.Error(w, "Forbidden - CSRF token invalid", http.StatusForbidden)
		})),
		csrf.Path("/"),
		csrf.SameSite(csrf.SameSiteLaxMode),
		csrf.Secure(!constants.DEBUG_MODE),
	)

	r.Use(csrfMiddleware)
	r.Use(site.NoCacheForHTML)
	// r.Use(middleware.Recoverer)
	r.Use(site.TryPutUserInContextMiddleware)

	r.Get("/", site.Home)
	r.Get("/demo", site.Demo)
	r.Post("/demo", site.Demo)
	r.Get("/terms-and-conditions", func(w http.ResponseWriter, r *http.Request) {
		site.RenderTemplate(w, r, "terms_and_conditions", nil)
	})
	for _, method := range []string{"GET", "POST"} {
		r.MethodFunc(method, "/signin", site.UserSignIn)
		r.MethodFunc(method, "/signup", site.UserSignUp)
	}
	r.Post("/logout", site.UserLogout)

	// Passkey (WebAuthn) discoverable login for unauthenticated users.
	r.Post("/passkeys/login/begin", site.PasskeyLoginBegin)
	r.Post("/passkeys/login/finish", site.PasskeyLoginFinish)

	r.With(site.AuthProtectedMiddleware).Route("/dashboard", func(r chi.Router) {
		site.DashboardRoutes(r)
		// Passkey (WebAuthn) management for the signed-in user.
		r.Get("/passkeys", site.PasskeyList)
		r.Post("/passkeys/register/begin", site.PasskeyRegisterBegin)
		r.Post("/passkeys/register/finish", site.PasskeyRegisterFinish)
		r.Post("/passkeys/password-login", site.PasskeySetPasswordLogin)
		r.Post("/passkeys/{id}/delete", site.PasskeyDelete)
	})

	fileServer := http.FileServer(http.Dir("./assets"))
	r.Get("/dashboard-worker.js", func(w http.ResponseWriter, r *http.Request) {
		script, err := os.ReadFile("assets/js/worker.js")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		fmt.Fprintf(w, "const build = %q;\n%s", "kitty-assets-"+buildRevision, script)
	})
	r.Handle("/assets/*", http.StripPrefix("/assets", fileServer))

	return site.HostRouter(r)
}

func Logger(next http.Handler) http.Handler {
	// Define color functions
	gray := color.New(color.FgHiBlack).SprintFunc()
	blue := color.New(color.FgBlue).SprintFunc()
	magenta := color.New(color.FgMagenta).SprintFunc()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Wrap writer to capture status and bytes
		ww := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		// Process request
		next.ServeHTTP(ww, r)

		// Compute duration
		duration := time.Since(start)

		// Determine level and status coloring
		var level, statusStr string
		switch {
		case ww.statusCode >= 500:
			level = "ERROR"
			statusStr = color.New(color.FgRed).Sprintf("%d", ww.statusCode)
		case ww.statusCode >= 400:
			level = "WARN"
			statusStr = color.New(color.FgYellow).Sprintf("%d", ww.statusCode)
		case ww.statusCode >= 300:
			level = "INFO"
			statusStr = color.New(color.FgCyan).Sprintf("%d", ww.statusCode)
		default: // 2xx and others
			level = "INFO"
			statusStr = color.New(color.FgGreen).Sprintf("%d", ww.statusCode)
		}

		// Duration coloring
		var durStr string
		switch {
		case duration > 500*time.Millisecond:
			durStr = color.New(color.FgRed).Sprintf("%v", duration)
		case duration > 100*time.Millisecond:
			durStr = color.New(color.FgYellow).Sprintf("%v", duration)
		default:
			durStr = color.New(color.FgGreen).Sprintf("%v", duration)
		}

		// Size formatting
		var sizeStr string
		switch {
		case ww.bytesWritten > 1024*1024:
			sizeStr = fmt.Sprintf("%.1fMB", float64(ww.bytesWritten)/(1024*1024))
		case ww.bytesWritten > 1024:
			sizeStr = fmt.Sprintf("%.1fKB", float64(ww.bytesWritten)/1024)
		default:
			sizeStr = fmt.Sprintf("%dB", ww.bytesWritten)
		}

		log.Printf("%s %s %s %s %s %s",
			gray(fmt.Sprintf("[%s]", level)),
			blue(r.Method),
			magenta(r.URL.Path),
			statusStr,
			durStr,
			gray(fmt.Sprintf("(%s)", sizeStr)),
		)
	})
}

// responseWriter captures status code and bytes written
type responseWriter struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int
	wroteHeader  bool
}

func (rw *responseWriter) WriteHeader(code int) {
	if rw.wroteHeader {
		return
	}
	rw.statusCode = code
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.bytesWritten += n
	return n, err
}
