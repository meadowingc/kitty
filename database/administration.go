package database

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

type Invitation struct {
	ID          uint
	Digest      string `gorm:"uniqueIndex"`
	CreatedAt   time.Time
	CreatedBy   uint
	ExpiresAt   *time.Time
	MaxUses     int
	Uses        int
	Revoked     bool
	Redemptions []Redemption
}

type Redemption struct {
	ID           uint
	InvitationID uint `gorm:"index"`
	Username     string
	CreatedAt    time.Time
}

type Suspension struct {
	UserID uint `gorm:"primaryKey;autoIncrement:false"`
}

type Login struct {
	Digest    string    `gorm:"primaryKey"`
	UserID    uint      `gorm:"index"`
	ExpiresAt time.Time `gorm:"index"`
}

func TokenDigest(token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
}

func NewLogin(tx *gorm.DB, id uint, token string) error {
	return tx.Create(&Login{Digest: TokenDigest(token), UserID: id, ExpiresAt: time.Now().UTC().AddDate(1, 0, 0)}).Error
}

func ActiveSites(tx *gorm.DB) *gorm.DB {
	return tx.Where("sites.user_id NOT IN (SELECT user_id FROM suspensions)")
}

func ActiveUsers(tx *gorm.DB) *gorm.DB {
	return tx.Where("users.id NOT IN (SELECT user_id FROM suspensions)")
}

func (i Invitation) Status() string {
	switch {
	case i.Revoked:
		return "Revoked"
	case i.Uses >= i.MaxUses:
		return "Used"
	case i.ExpiresAt != nil && !i.ExpiresAt.After(time.Now()):
		return "Expired"
	default:
		return "Active"
	}
}

func CreateInvitation(admin uint, uses, days int) (string, error) {
	if uses < 1 || uses > 100 || days < 0 || days > 365 {
		return "", errors.New("choose 1–100 uses and 0–365 days")
	}
	code := rand.Text()
	invite := Invitation{Digest: TokenDigest(code), CreatedBy: admin, MaxUses: uses}
	if days > 0 {
		expiry := time.Now().UTC().AddDate(0, 0, days)
		invite.ExpiresAt = &expiry
	}
	if err := GetDB().Create(&invite).Error; err != nil {
		return "", err
	}
	return code, nil
}

var ErrInvitation = errors.New("invalid, expired or used invitation")

func RegisterInvited(user *User, code string) error {
	return register(user, TokenDigest(code))
}

// The conditional increment, audit row, account and first snapshot commit together.
func redeem(tx *gorm.DB, digest, username string) error {
	res := tx.Model(&Invitation{}).Where("digest=? AND NOT revoked AND uses < max_uses AND (expires_at IS NULL OR expires_at > ?)", digest, time.Now().UTC()).
		UpdateColumn("uses", gorm.Expr("uses + 1"))
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrInvitation
	}
	var invite Invitation
	if err := tx.Select("id").Where("digest=?", digest).First(&invite).Error; err != nil {
		return err
	}
	return tx.Create(&Redemption{InvitationID: invite.ID, Username: username}).Error
}
