package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
)

var meta = Meta{
	Provider:    cloud.AWS,
	Account:     "111111111111",
	TakenAt:     time.Date(2027, 1, 2, 3, 4, 5, 6, time.UTC),
	Limitations: []string{"eu-west-3: access denied"},
	Duration:    90 * time.Second,
	Snapshot:    []byte(`{"iam":{}}`),
}

func open(t testing.TB, path string) *Store {
	t.Helper()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// sample has awkward values: quotes, unicode, and two edges between one pair.
func sample(t testing.TB) *graph.Graph {
	t.Helper()
	g := graph.New()
	must(t, g.AddNode(graph.Node{ID: graph.Internet, Kind: graph.KindInternet}))
	must(t, g.AddNode(graph.Node{
		ID: "arn:aws:iam::111111111111:role/app", Kind: graph.KindRole, Name: `app "prod" 'ü'`,
		Provider: cloud.AWS, Account: "111111111111", Props: map[string]string{"tag:team": "a;b\n\"c\""},
	}))
	must(t, g.AddNode(graph.Node{ID: "arn:aws:s3:::data", Kind: graph.KindBucket, Region: "eu-west-1"}))
	for _, e := range []graph.Edge{
		{From: graph.Internet, To: "arn:aws:iam::111111111111:role/app", Kind: graph.EdgeReaches, Props: map[string]string{"ports": "443/tcp"}},
		{From: "arn:aws:iam::111111111111:role/app", To: "arn:aws:s3:::data", Kind: graph.EdgeCanRead},
		{From: "arn:aws:iam::111111111111:role/app", To: "arn:aws:s3:::data", Kind: graph.EdgeCanDelete},
	} {
		must(t, g.AddEdge(e))
	}
	return g
}

func check(t *testing.T, s *Store, want *graph.Graph, wantMeta Meta) {
	t.Helper()
	got, gotMeta, err := s.Load(context.Background())
	must(t, err)
	if !reflect.DeepEqual(got.Nodes(), want.Nodes()) {
		t.Errorf("nodes:\n got %+v\nwant %+v", got.Nodes(), want.Nodes())
	}
	if !reflect.DeepEqual(got.Edges(), want.Edges()) {
		t.Errorf("edges:\n got %+v\nwant %+v", got.Edges(), want.Edges())
	}
	if !reflect.DeepEqual(gotMeta, wantMeta) {
		t.Errorf("meta: got %+v, want %+v", gotMeta, wantMeta)
	}
}

func TestRoundTrip(t *testing.T) {
	// Characters that mean something in a database URL.
	path := filepath.Join(t.TempDir(), "a dir?x=1#y 100%", "state.db")
	s := open(t, path)
	must(t, s.Save(context.Background(), sample(t), meta))
	check(t, s, sample(t), meta)

	must(t, s.Close())
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("database is not where it was asked for: %v", err)
	}
	check(t, open(t, path), sample(t), meta)
}

func TestLoadBeforeSave(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	if g, _, err := s.Load(context.Background()); !errors.Is(err, ErrNoSnapshot) || g != nil {
		t.Errorf("got %v, %v", g, err)
	}
}

func TestSaveReplaces(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	must(t, s.Save(context.Background(), sample(t), meta))

	next := graph.New()
	must(t, next.AddNode(graph.Node{ID: "only", Kind: graph.KindUser}))
	nextMeta := Meta{Account: "222222222222", TakenAt: meta.TakenAt.Add(time.Hour)}
	must(t, s.Save(context.Background(), next, nextMeta))
	check(t, s, next, nextMeta)
}

func TestFailedSaveKeepsTheOldSnapshot(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	must(t, s.Save(context.Background(), sample(t), meta))

	// Fail part way through, after the old rows have been deleted.
	_, err := s.db.Exec("CREATE TRIGGER fail BEFORE INSERT ON edges BEGIN SELECT RAISE(ABORT, 'no'); END")
	must(t, err)
	if err := s.Save(context.Background(), sample(t), Meta{Account: "other"}); err == nil {
		t.Fatal("save should have failed")
	}
	check(t, s, sample(t), meta)
}

func TestReadersDuringSavesSeeWholeSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	writer, reader := open(t, path), open(t, path)
	snapshot := func(n int) *graph.Graph {
		g := graph.New()
		for i := range n {
			must(t, g.AddNode(graph.Node{ID: graph.NodeID(fmt.Sprint(i)), Kind: graph.KindRole}))
		}
		return g
	}
	small, large := snapshot(10), snapshot(500)
	must(t, writer.Save(context.Background(), small, Meta{Account: "10"}))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 20 {
			g, m := large, Meta{Account: "500"}
			if i%2 == 1 {
				g, m = small, Meta{Account: "10"}
			}
			if err := writer.Save(context.Background(), g, m); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for range 50 {
		g, m, err := reader.Load(context.Background())
		if err != nil {
			t.Error(err)
			break
		}
		if fmt.Sprint(g.NodeCount()) != m.Account {
			t.Errorf("loaded %d nodes with the details of a %s node snapshot", g.NodeCount(), m.Account)
			break
		}
	}
	wg.Wait()
}

func TestFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permissions")
	}
	dir := filepath.Join(t.TempDir(), ".heawood")
	s := open(t, filepath.Join(dir, "state.db"))
	must(t, s.Save(context.Background(), sample(t), meta))

	must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is %v", path, info.Mode().Perm())
		}
		return nil
	}))
}

func TestRefusesANewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s := open(t, path)
	_, err := s.db.Exec("PRAGMA user_version = 99")
	must(t, err)
	must(t, s.Close())
	if _, err := Open(context.Background(), path); !errors.Is(err, ErrNewerSchema) {
		t.Errorf("got %v", err)
	}
}

func TestRefusesAFileThatIsNotADatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	must(t, os.WriteFile(path, []byte("this is not a database, keep it as it is\n"), 0o600))
	if _, err := Open(context.Background(), path); err == nil {
		t.Fatal("opened a text file")
	}
	if b, _ := os.ReadFile(path); string(b) != "this is not a database, keep it as it is\n" {
		t.Errorf("file was changed: %q", b)
	}
}

// large is about the size of the graph package's benchmark graph.
func large(t testing.TB) *graph.Graph {
	g := graph.New()
	id := func(i int) graph.NodeID {
		return graph.NodeID(fmt.Sprintf("arn:aws:test:eu-west-1:111111111111:thing/%06d", i))
	}
	for i := range 50_000 {
		must(t, g.AddNode(graph.Node{ID: id(i), Kind: graph.KindInstance, Name: fmt.Sprint("thing-", i), Region: "eu-west-1"}))
	}
	for i := range 182_000 {
		must(t, g.AddEdge(graph.Edge{From: id(i % 50_000), To: id((i*7 + i/50_000 + 1) % 50_000), Kind: graph.EdgeReaches}))
	}
	return g
}

func BenchmarkSave(b *testing.B) {
	s, g := open(b, filepath.Join(b.TempDir(), "state.db")), large(b)
	for b.Loop() {
		must(b, s.Save(context.Background(), g, meta))
	}
	b.ReportMetric(float64(g.EdgeCount()), "edges")
}

func BenchmarkLoad(b *testing.B) {
	s := open(b, filepath.Join(b.TempDir(), "state.db"))
	must(b, s.Save(context.Background(), large(b), meta))
	for b.Loop() {
		_, _, err := s.Load(context.Background())
		must(b, err)
	}
}
