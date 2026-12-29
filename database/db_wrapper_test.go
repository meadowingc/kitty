package database

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInvitationExpiryAndLimit(t *testing.T) {
	t.Setenv("KITTY_DB_PATH", filepath.Join(t.TempDir(), "sites.db"))
	t.Setenv("KITTY_REQUIRE_DATABASE", "false")
	t.Cleanup(CloseDB)
	code, err := CreateInvitation(1, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		if err := RegisterInvited(&User{Username: name, SessionToken: name}, code); err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(RegisterInvited(&User{Username: "third"}, code), ErrInvitation) {
		t.Fatal("exceeded invitation limit")
	}
	code, err = CreateInvitation(1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := GetDB().Model(&Invitation{}).Where("digest=?", TokenDigest(code)).Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(RegisterInvited(&User{Username: "expired"}, code), ErrInvitation) {
		t.Fatal("used expired invitation")
	}
}

func TestRequiredDatabaseDoesNotCreateState(t *testing.T) {
	for _, name := range []string{"absent.db", "absent/kitty.db", "absent.db?mode=rwc"} {
		path := filepath.Join(t.TempDir(), name)
		if db, err := openDatabase(path, true); err == nil {
			connection, _ := db.DB()
			connection.Close()
			t.Fatalf("required missing database opened: %s", name)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("missing database was created: %v", err)
		}
	}
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openDatabase(path, true); err == nil {
		t.Fatal("required empty database accepted")
	}
}

func TestUpgradeSitesDatabase(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		testUpgrade(t, `DROP TABLE redemptions; DROP TABLE invitations; DROP TABLE suspensions; PRAGMA user_version=1`)
	})
	t.Run("v2", func(t *testing.T) { testUpgrade(t, `PRAGMA user_version=2`) })
}

func testUpgrade(t *testing.T, downgrade string) {
	path := filepath.Join(t.TempDir(), "sites.db")
	db, err := openDatabase(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&User{Username: "existing"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`DROP TABLE logins; ALTER TABLE users ADD COLUMN session_token TEXT;
		UPDATE users SET session_token = 'old-login'; ` + downgrade).Error; err != nil {
		t.Fatal(err)
	}
	conn, _ := db.DB()
	conn.Close()
	db, err = openDatabase(path, true)
	if err != nil {
		t.Fatal(err)
	}
	conn, _ = db.DB()
	defer conn.Close()
	var user User
	if err := ActiveUsers(db).First(&user).Error; err != nil || user.Username != "existing" || !db.Migrator().HasTable(&Redemption{}) {
		t.Fatal("upgrade failed", err)
	}
	var login Login
	if err := db.Where("digest=?", TokenDigest("old-login")).First(&login).Error; err != nil || login.UserID != user.ID {
		t.Fatal("login lost on upgrade", err)
	}
	var remaining int
	if err := db.Raw("SELECT count(*) FROM users WHERE session_token IS NOT NULL").Scan(&remaining).Error; err != nil || remaining != 0 {
		t.Fatal("legacy token still stored", err)
	}
}

func TestExistingDatabaseAndLiteralPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kitty?mode=ro.db")
	db, err := openDatabase(path, false)
	if err != nil {
		t.Fatal(err)
	}
	user := User{Username: "preserved"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	connection, _ := db.DB()
	connection.Close()
	db, err = openDatabase(path, true)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ = db.DB()
	defer connection.Close()
	var found User
	if err := db.First(&found, user.ID).Error; err != nil || found.Username != user.Username {
		t.Fatalf("existing row changed: %v", err)
	}
}
