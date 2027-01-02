package site

import (
	"encoding/json"
	"errors"
	"kitty/database"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/gorilla/csrf"
	"gorm.io/gorm"
)

// Volumes use letter runs between Gutenberg plain-text markers, including
// notes and internal apostrophes/hyphens, rounded to the nearest thousand.
var witchProjects = []struct {
	Name    string `json:"name"`
	Detail  string `json:"detail"`
	Edition int    `json:"edition"`
	Words   int    `json:"words"`
	Stars   int    `json:"stars"`
}{
	{"Journal entry", "One evening in her own words.", 0, 1000, 1},
	{"Letter to the coven", "Share the latest village gossip.", 0, 3000, 5},
	{"Witch’s Weekly submission", "Send in a story for the autumn issue.", 0, 10000, 19},
	{"The Golden Calf, Which the World Adores, and Desires", "Johann Friedrich Helvetius", 14641, 16000, 33},
	{"The Kybalion", "Three Initiates", 14209, 34000, 78},
	{"Alchemy: Ancient and Modern", "H. Stanley Redgrove", 43240, 41000, 99},
	{"The Book of Talismans, Amulets, and Zodiacal Gems", "William Thomas & Kate Pavitt", 78789, 60000, 150},
	{"The Folk-lore of Plants", "T. F. Thiselton-Dyer", 10118, 76000, 198},
	{"Hidden Symbolism of Alchemy and the Occult Arts", "Herbert Silberer · tr. Smith Ely Jelliffe", 27755, 113000, 316},
	{"The Golden Bough: A Study of Magic and Religion", "James George Frazer · abridged", 3623, 410000, 1435},
}

var inkCost = map[string]int{"Sage": 0, "Blackberry": 5, "Midnight": 10}
var witchArt = []string{"The writing desk", "Moonrise", "One Line"}

func goal(name string) (letters, stars int) {
	for _, p := range witchProjects {
		if p.Name == name {
			return p.Words * 5, p.Stars
		}
	}
	return 0, 0
}

func validWitch(s *database.Hedgewitch) bool {
	if s.Balance < 0 || s.Balance > 1<<40 || len(s.Owned) > len(inkCost) ||
		!slices.Contains(witchArt, s.Art) || !slices.Contains(s.Owned, s.Colors) || !slices.Contains(s.Owned, "Sage") {
		return false
	}
	for i, name := range s.Owned {
		if _, ok := inkCost[name]; !ok || slices.Contains(s.Owned[:i], name) {
			return false
		}
	}
	if s.Project == "" {
		return s.Run == "" && s.Letters == 0
	}
	limit, _ := goal(s.Project)
	return uuid.Validate(s.Run) == nil && s.Letters >= 0 && s.Letters < limit
}

type witchAction struct {
	Kind, Value, Run, Previous string
	Letters                    int
	Legacy                     *database.Hedgewitch
}

func applyWitch(s *database.Hedgewitch, a witchAction) bool {
	switch a.Kind {
	case "start":
		limit, _ := goal(a.Value)
		if limit == 0 || uuid.Validate(a.Run) != nil || a.Run == s.Run {
			return false
		}
		if a.Previous == s.Run {
			s.Project, s.Run, s.Letters = a.Value, a.Run, 0
		}
	case "write":
		if a.Letters <= 0 || a.Letters > 1<<30 || a.Run == "" {
			return false
		}
		if a.Run == s.Run {
			s.Letters += a.Letters
			if limit, stars := goal(s.Project); s.Letters >= limit {
				s.Balance += stars
				s.Project, s.Run, s.Letters = "", "", 0
			}
		}
	case "ink":
		cost, ok := inkCost[a.Value]
		if !ok {
			return false
		}
		if !slices.Contains(s.Owned, a.Value) {
			if s.Balance < cost {
				return true // Another device spent the stars first.
			}
			s.Balance -= cost
			s.Owned = append(s.Owned, a.Value)
		}
		s.Colors = a.Value
	case "art":
		if !slices.Contains(witchArt, a.Value) {
			return false
		}
		s.Art = a.Value
	default:
		return false
	}
	return true
}

// Two pre-sync browsers may have independent saves. Never add their wallets
// or replace an account manuscript, but keep unlocks and the furthest copy.
func importWitch(state, old *database.Hedgewitch) *database.Hedgewitch {
	if state == nil {
		return old
	}
	state.Balance = max(state.Balance, old.Balance)
	if state.Project == old.Project {
		state.Letters = max(state.Letters, old.Letters)
	}
	for _, name := range old.Owned {
		if !slices.Contains(state.Owned, name) {
			state.Owned = append(state.Owned, name)
		}
	}
	return state
}

func hedgewitch(w http.ResponseWriter, r *http.Request) {
	site := ownSite(w, r)
	if site == nil {
		return
	}
	repo := r.Header.Get("X-Kitty-Site")
	if repo != site.Repository {
		http.Error(w, "Sign in to the original account to sync.", http.StatusConflict)
		return
	}
	device := r.FormValue("device")
	state, receipt := site.Source.Hedgewitch, site.Source.WidgetReceipts[device]
	if r.Method == http.MethodPost {
		var batch struct {
			Sequence uint64
			Actions  []witchAction
		}
		raw := r.FormValue("batch")
		if uuid.Validate(device) != nil || len(raw) > 64<<10 || json.Unmarshal([]byte(raw), &batch) != nil ||
			batch.Sequence == 0 || len(batch.Actions) == 0 || len(batch.Actions) > 128 {
			http.Error(w, "Invalid progress batch", http.StatusBadRequest)
			return
		}
		invalid := errors.New("invalid progress")
		err := change(site.UserID, func(tx *gorm.DB, s *database.Site) (string, bool, error) {
			if s.Repository != repo {
				return "", false, database.ErrConflict
			}
			src := &s.Source
			state, receipt = src.Hedgewitch, src.WidgetReceipts[device]
			if batch.Sequence <= receipt {
				return "", false, nil
			}
			if batch.Sequence != receipt+1 || (receipt == 0 && len(src.WidgetReceipts) >= 256) {
				return "", false, invalid
			}
			for i, a := range batch.Actions {
				if a.Kind == "import" {
					if i != 0 || receipt != 0 || a.Legacy == nil || !validWitch(a.Legacy) {
						return "", false, invalid
					}
					state = importWitch(state, a.Legacy)
					continue
				}
				if state == nil {
					state = &database.Hedgewitch{Colors: "Sage", Art: witchArt[0], Owned: []string{"Sage"}}
				}
				if !applyWitch(state, a) {
					return "", false, invalid
				}
			}
			if !validWitch(state) {
				return "", false, invalid
			}
			if src.WidgetReceipts == nil {
				src.WidgetReceipts = map[string]uint64{}
			}
			receipt, src.WidgetReceipts[device], src.Hedgewitch = batch.Sequence, batch.Sequence, state
			return database.HedgewitchCheckpoint, false, nil
		})
		if err != nil {
			switch {
			case errors.Is(err, database.ErrConflict):
				http.Error(w, "Sign in to the original account to sync.", http.StatusConflict)
			case errors.Is(err, invalid):
				http.Error(w, "Invalid progress", http.StatusBadRequest)
			default:
				http.Error(w, "Could not save progress", http.StatusInternalServerError)
			}
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "receipt": receipt, "csrf": csrf.Token(r)})
}
