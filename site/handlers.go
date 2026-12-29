package site

import (
	"errors"
	"kitty/constants"
	"kitty/database"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func loginCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: string(AuthenticatedUserTokenCookieName), Value: token, Path: "/",
		MaxAge: 365 * 24 * 60 * 60, HttpOnly: true, Secure: !constants.DEBUG_MODE, SameSite: http.SameSiteLaxMode,
	})
}

func signIn(w http.ResponseWriter, id uint, password bool) error {
	token, err := generateAuthToken()
	if err != nil {
		return err
	}
	err = database.GetDB().Transaction(func(tx *gorm.DB) error {
		q := database.ActiveUsers(tx).Select("id")
		if password {
			q = q.Where("password_login_disabled = ?", false)
		}
		if err := q.First(&database.User{}, id).Error; err != nil {
			return err
		}
		if err := tx.Where("expires_at <= ?", time.Now().UTC()).Delete(&database.Login{}).Error; err != nil {
			return err
		}
		return database.NewLogin(tx, id, token)
	})
	if err == nil {
		loginCookie(w, token)
	}
	return err
}

func UserSignIn(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		adminUser := getSignedInUserOrNil(r)
		if adminUser == nil {
			RenderTemplate(w, r, "signin", nil)
			return
		} else {
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			return
		}

	} else {
		username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
		password := r.FormValue("password")

		var admin database.User
		result := database.ActiveUsers(database.GetDB()).Where("username = ?", username).First(&admin)
		if result.Error != nil {
			renderPage(w, r, "signin", nil, http.StatusUnauthorized, "Check your username and password and try again.")
			return
		}

		if admin.PasswordLoginDisabled {
			renderPage(w, r, "signin", nil, http.StatusUnauthorized, "Password login is disabled. Sign in with a passkey instead.")
			return
		}

		err := bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(password))
		if err != nil {
			renderPage(w, r, "signin", nil, http.StatusUnauthorized, "Check your username and password and try again.")
			return
		}

		if err := signIn(w, admin.ID, true); err != nil {
			http.Error(w, "Error signing in", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	}
}

func UserSignUp(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		adminUser := getSignedInUserOrNil(r)
		if adminUser == nil {
			RenderTemplate(w, r, "signup", nil)
			return
		} else {
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			return
		}

	} else {
		username := strings.ToLower(strings.TrimSpace(r.FormValue("username")))
		password := r.FormValue("password")
		if !database.ValidHandle(username) || len(username) > maxHandleLength() || shortOrigin(&database.Site{Handle: username}) == AppURL() {
			renderPage(w, r, "signup", nil, http.StatusBadRequest, "Choose another username. Use a–z, 0–9 and hyphens only, with no hyphens at either end.")
			return
		}
		if password == "" || len(password) > 72 {
			renderPage(w, r, "signup", nil, http.StatusBadRequest, "Enter a password no longer than 72 bytes.")
			return
		}
		code := strings.TrimSpace(r.PostFormValue("invite"))
		if inviteOnly() && code == "" {
			renderPage(w, r, "signup", nil, http.StatusForbidden, "Check your invitation code and try again.")
			return
		}

		passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			http.Error(w, "Error creating account: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Create a new token and store it in a cookie
		token, err := generateAuthToken()
		if err != nil {
			http.Error(w, "Error creating account: "+err.Error(), http.StatusInternalServerError)
			return
		}

		newAdmin := database.User{Username: username, PasswordHash: passwordHash, SessionToken: token}

		if inviteOnly() && code != os.Getenv("KITTY_INVITE") {
			err = database.RegisterInvited(&newAdmin, code)
		} else {
			err = database.Register(&newAdmin)
		}
		if errors.Is(err, database.ErrInvitation) {
			renderPage(w, r, "signup", nil, http.StatusForbidden, "That invitation is invalid, expired or already used.")
			return
		}
		if err != nil {
			renderPage(w, r, "signup", nil, http.StatusConflict, "Could not create this site. Try a different username.")
			return
		}

		loginCookie(w, token)
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
	}
}

func UserLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(string(AuthenticatedUserTokenCookieName)); err == nil {
		if err := database.GetDB().Where("digest = ?", database.TokenDigest(cookie.Value)).Delete(&database.Login{}).Error; err != nil {
			http.Error(w, "Could not sign out; retry", http.StatusInternalServerError)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     string(AuthenticatedUserTokenCookieName),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   !constants.DEBUG_MODE,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}
