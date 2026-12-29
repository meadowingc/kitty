package site

import (
	"errors"
	"kitty/database"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"gorm.io/gorm"
)

func inviteOnly() bool {
	return os.Getenv("KITTY_INVITE_ONLY") == "true" || os.Getenv("KITTY_INVITE") != ""
}

func isAdmin(id uint) bool {
	return id != 0 && slices.Contains(strings.Split(os.Getenv("KITTY_ADMIN_IDS"), ","), strconv.FormatUint(uint64(id), 10))
}

type accountRow struct {
	ID               uint
	Username         string
	Admin, Suspended bool
	StorageKiB       int64 `gorm:"column:storage_kib"`
}

func administration(w http.ResponseWriter, r *http.Request) {
	user := getSignedInUserOrNil(r)
	if user == nil || !isAdmin(user.ID) {
		http.Error(w, "Instance administrators only", http.StatusForbidden)
		return
	}
	db := database.GetDB()
	if r.Method == http.MethodPost {
		action := r.PostFormValue("action")
		if action == "invite" && inviteOnly() {
			uses, e1 := strconv.Atoi(r.PostFormValue("uses"))
			days, e2 := strconv.Atoi(r.PostFormValue("days"))
			if e1 != nil || e2 != nil || uses < 1 || uses > 100 || days < 0 || days > 365 {
				http.Error(w, "Use 1–100 registrations and 0–365 days.", http.StatusBadRequest)
				return
			}
			code, err := database.CreateInvitation(user.ID, uses, days)
			if err != nil {
				log.Print(err)
				http.Error(w, "Could not create invitation", http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{"code": code, "link": AppURL() + "/signup#invite=" + code})
			return
		}
		id, err := strconv.ParseUint(r.PostFormValue("id"), 10, 32)
		if err != nil || id == 0 {
			http.Error(w, "Invalid ID", http.StatusBadRequest)
			return
		}
		switch action {
		case "revoke":
			err = db.Model(&database.Invitation{}).Where("id=?", id).Update("revoked", true).Error
		case "suspend", "resume":
			if isAdmin(uint(id)) {
				http.Error(w, "Administrators cannot be suspended", http.StatusForbidden)
				return
			}
			err = db.Transaction(func(tx *gorm.DB) error {
				row := database.Suspension{UserID: uint(id)}
				if action == "resume" {
					return tx.Delete(&row).Error
				}
				res := tx.Model(&database.User{}).Where("id=?", id).Update("session_token", nil)
				if res.Error != nil {
					return res.Error
				}
				if res.RowsAffected != 1 {
					return gorm.ErrRecordNotFound
				}
				return tx.Create(&row).Error
			})
		default:
			err = errors.New("unknown administration action")
		}
		if err != nil {
			log.Print(err)
			http.Error(w, "Could not update this record. Reload and try again.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/dashboard/admin", http.StatusSeeOther)
		return
	}
	var accounts []accountRow
	var invites []database.Invitation
	err := db.Raw(`SELECT u.id, u.username, x.user_id IS NOT NULL AS suspended,
		(length(CAST(s.source AS BLOB)) + 1023 +
		 COALESCE((SELECT sum(length(data)) FROM media WHERE site_id=s.id),0) +
		 COALESCE((SELECT sum(length(data)) FROM files WHERE site_id=s.id),0)) / 1024 AS storage_kib
		FROM users u JOIN sites s ON u.id=s.user_id LEFT JOIN suspensions x ON x.user_id=u.id
		ORDER BY u.username`).Scan(&accounts).Error
	if err == nil {
		err = db.Omit("digest").Preload("Redemptions").Order("id desc").Find(&invites).Error
	}
	if err != nil {
		log.Print(err)
		http.Error(w, "Could not load administration", http.StatusInternalServerError)
		return
	}
	for i := range accounts {
		accounts[i].Admin = isAdmin(accounts[i].ID)
	}
	RenderTemplate(w, r, "dashboard/admin", map[string]any{"Accounts": accounts, "Invites": invites, "Shared": os.Getenv("KITTY_INVITE") != ""})
}
