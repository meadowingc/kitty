package site

import (
	"fmt"
	"kitty/database"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
)

func TestSourceRoundTrip(t *testing.T) {
	src := database.NewSource("books")
	const starter = "## Reading notes\n\n- \n"
	src.Types["book"] = database.EntryType{Starter: starter}
	for i := 0; i < 2003; i++ {
		r := database.Revision{ID: uuid.NewString(), Type: "post", Path: fmt.Sprintf("books/r%d", i), Title: "Café", Body: "\n---\nbody\n", Published: time.Now().UTC()}
		src.Entries[r.ID] = &database.Entry{Live: &r}
	}
	id := sortedKeys(src.Entries)[0]
	draft := *src.Entries[id].Live
	draft.Body = "private"
	src.Entries[id].Draft = &draft
	files, err := sourceFiles(src, nil)
	if err != nil {
		t.Fatal(err)
	}
	tree := fstest.MapFS{}
	for k, v := range files {
		tree[k] = &fstest.MapFile{Data: v}
	}
	got, _, err := readSource(tree)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 2003 || got.Entries[id].Live.Body != src.Entries[id].Live.Body || got.Entries[id].Draft.Body != "private" {
		t.Fatal("incomplete recovery")
	}
	if got.Types["book"].Starter != starter {
		t.Fatal("recovery changed the starting Markdown")
	}
	tree["entries/collision.md"] = tree["entries/"+draft.Path+".md"]
	if _, _, err := readSource(tree); err == nil {
		t.Fatal("accepted duplicate")
	}
}
