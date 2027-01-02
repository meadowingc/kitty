package database

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

type User struct {
	gorm.Model
	Username              string `gorm:"uniqueIndex"`
	PasswordHash          []byte
	SessionToken          string `gorm:"-"` // Initial login, never persisted on the account.
	WebAuthnHandle        []byte
	PasswordLoginDisabled bool
}

type Passkey struct {
	gorm.Model
	UserID       uint `gorm:"index"`
	Name         string
	CredentialID string `gorm:"uniqueIndex"`
	Data         datatypes.JSON
}

// A site is the transaction boundary for edits, builds and queued snapshots.
// Only Source is portable. Identity, domain checks and transport stay local.
type Site struct {
	ID                 uint
	UserID             uint       `gorm:"uniqueIndex"`
	Handle             string     `gorm:"uniqueIndex"`
	Source             Source     `gorm:"serializer:json"`
	NextPublish        *time.Time `gorm:"index"`
	Domain             *string    `gorm:"uniqueIndex"`
	Challenge          string
	DomainChecked      time.Time
	DomainError        string
	Approved, Verified bool
	Remote             string
	Repository         string `gorm:"uniqueIndex"`
	LastCommit         string
	LastPush           string
	BackupError        string
	RetryAt            time.Time
}

type Source struct {
	Version                    int
	Title, Header, CSS, Home   string
	Theme, Font, Width, Layout string            `yaml:",omitempty"`
	Nav                        []string          `yaml:",omitempty"`
	Lua                        bool              `yaml:",omitempty"`
	JavaScript                 bool              `yaml:",omitempty"`
	Snippets                   map[string]string `yaml:"-"`
	Script                     string            `yaml:"-"`
	Backlinks                  bool
	LocalBacklinksOnly         bool `yaml:",omitempty"`
	DisableRename              bool `yaml:",omitempty"`
	FeedSummary                bool `yaml:",omitempty"`
	Types                      map[string]EntryType
	Redirects                  map[string]string
	Media                      []string
	Entries                    map[string]*Entry `yaml:"-"`
	Hedgewitch                 *Hedgewitch       `yaml:",omitempty" json:",omitempty"`
	WidgetReceipts             map[string]uint64 `yaml:"-" json:",omitempty"`
}

const HedgewitchCheckpoint = "Save Hedgewitch progress"

type Hedgewitch struct {
	Project string   `json:"project"`
	Run     string   `json:"run"`
	Letters int      `json:"letters"`
	Balance int      `json:"balance"`
	Colors  string   `json:"colors"`
	Art     string   `json:"art"`
	Owned   []string `json:"owned"`
}

type EntryType struct {
	Archive, Feed, Search   bool
	ShowFields              bool              `yaml:",omitempty"`
	Fields                  map[string]string `yaml:",omitempty"`
	Prefix, Starter, Layout string            `yaml:",omitempty"`
}

type Entry struct {
	Version                uint64
	Live, Draft, Scheduled *Revision
	Trashed                bool
}

func (e Entry) Current() *Revision {
	if e.Draft != nil {
		return e.Draft
	}
	return e.Live
}

type Revision struct {
	ID, Type, Path, Title        string
	Created, Updated             time.Time
	Published                    time.Time         `yaml:",omitempty"`
	Tags                         []string          `yaml:",omitempty"`
	Description, Image, Language string            `yaml:",omitempty"`
	Unlisted, Discover           bool              `yaml:",omitempty"`
	Fields                       map[string]string `yaml:",omitempty"`
	Aliases                      []string          `yaml:",omitempty"`
	Wiki                         map[string]string `yaml:",omitempty"`
	Body                         string            `yaml:"-"`
}

type Media struct {
	SiteID uint   `gorm:"primaryKey;autoIncrement:false"`
	Name   string `gorm:"primaryKey"`
	Data   []byte
}
type File struct {
	SiteID uint   `gorm:"primaryKey;autoIncrement:false"`
	Name   string `gorm:"primaryKey"`
	Data   []byte
}

type Change struct {
	ID      uint
	SiteID  uint `gorm:"index"`
	Message string
	Source  Source `gorm:"serializer:json"`
	Ready   time.Time
}

var handleRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var pathRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*)*$`)

func ValidHandle(s string) bool { return handleRE.MatchString(s) && s != "www" }
func ValidPath(s string) bool {
	first, _, _ := strings.Cut(s, "/")
	switch first {
	case "archive", "tags", "media", "assets", "search", "index":
		return false
	}
	return len(s) <= 200 && pathRE.MatchString(s)
}

func NewSource(handle string) Source {
	return Source{Version: 1, Title: handle, Backlinks: true, Entries: map[string]*Entry{}, Redirects: map[string]string{}, Types: map[string]EntryType{
		"post": {Archive: true, Feed: true, Search: true}, "page": {Search: true},
	}}
}

func Register(user *User) error {
	return register(user, "")
}

func register(user *User, digest string) error {
	return GetDB().Transaction(func(tx *gorm.DB) error {
		if digest != "" {
			if err := redeem(tx, digest, user.Username); err != nil {
				return err
			}
		}
		if err := tx.Create(user).Error; err != nil {
			return err
		}
		if user.SessionToken != "" {
			if err := NewLogin(tx, user.ID, user.SessionToken); err != nil {
				return err
			}
		}
		s := Site{UserID: user.ID, Handle: user.Username, Repository: uuid.NewString(), Source: NewSource(user.Username)}
		if err := tx.Create(&s).Error; err != nil {
			return err
		}
		return s.Queue(tx, "Create site", false)
	})
}

func (s *Site) Queue(tx *gorm.DB, message string, debounce bool) error {
	now := time.Now()
	if debounce {
		var last Change
		res := tx.Select("id", "ready", "message").Where("site_id = ?", s.ID).Order("id desc").Limit(1).Find(&last)
		if res.Error != nil {
			return res.Error
		}
		if last.Ready.After(now) {
			// Keep the draft title in entry history when both saves coalesce.
			if message == HedgewitchCheckpoint {
				message = last.Message
			}
			if err := tx.Delete(&last).Error; err != nil {
				return err
			}
		}
		now = now.Add(15 * time.Second)
	} else {
		if err := tx.Model(&Change{}).Where("site_id=? AND ready>?", s.ID, now).Update("ready", now).Error; err != nil {
			return err
		}
	}
	return tx.Create(&Change{SiteID: s.ID, Source: s.Source, Message: message, Ready: now}).Error
}

var ErrConflict = errors.New("newer changes exist; reload or save a copy")

func (s *Source) SaveDraft(r Revision, version uint64) error {
	if _, ok := s.Types[r.Type]; !ok {
		return errors.New("unknown entry type")
	}
	if id, err := uuid.Parse(r.ID); err != nil || id.String() != r.ID {
		return errors.New("invalid entry ID")
	}
	e := s.Entries[r.ID]
	if e == nil {
		e = &Entry{}
	}
	if e.Version != version || e.Trashed {
		return ErrConflict
	}
	if r.Path != "" && !ValidPath(r.Path) {
		return errors.New("choose a lowercase path without reserved segments")
	}
	r.Updated = time.Now().UTC()
	r.Created = r.Updated
	if old := e.Current(); old != nil {
		r.Created = old.Created
		r.Published = old.Published
	}
	e.Version++
	e.Draft = &r
	s.Entries[r.ID] = e
	return nil
}

func (s *Source) Promote(id string, scheduled bool, now time.Time) error {
	e := s.Entries[id]
	if e == nil || e.Trashed {
		return errors.New("entry unavailable")
	}
	r := e.Draft
	if scheduled {
		r = e.Scheduled
	}
	if r == nil || r.Published.After(now) || !ValidPath(r.Path) || strings.TrimSpace(r.Title) == "" {
		return errors.New("a title and valid path are required to publish a due revision")
	}
	if target, ok := s.Redirects[r.Path]; ok && target != id {
		return errors.New("path reserved by redirect")
	}
	for other, x := range s.Entries {
		if other != id && (x.Live != nil && x.Live.Path == r.Path || x.Scheduled != nil && x.Scheduled.Path == r.Path) {
			return errors.New("path already in use")
		}
	}
	delete(s.Redirects, r.Path)
	if e.Live != nil && e.Live.Path != r.Path {
		s.Redirects[e.Live.Path] = id
	}
	if r.Published.IsZero() {
		r.Published = now
	}
	if !scheduled || e.Draft != nil && e.Draft.Updated.Equal(r.Updated) {
		e.Draft = nil
	} else if e.Draft != nil {
		e.Draft.Published = r.Published
	}
	if r.Unlisted && s.Home == id {
		s.Home = ""
	}
	e.Live = r
	e.Scheduled = nil
	e.Version++
	return nil
}
