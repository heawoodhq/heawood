package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/store"
)

type fakeProvider struct {
	result provider.Result
	err    error
}

func (f fakeProvider) Cloud() cloud.Name                                { return cloud.AWS }
func (f fakeProvider) Collect(context.Context) (provider.Result, error) { return f.result, f.err }

func runSync(t *testing.T, p fakeProvider, args ...string) (string, signIn, error) {
	t.Helper()
	var got signIn
	cmd := newSyncCmd(func(_ context.Context, in signIn) (provider.Provider, error) {
		got = in
		return p, nil
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), got, err
}

func TestSync(t *testing.T) {
	g := graph.New()
	if err := g.AddNode(graph.Node{ID: "a", Kind: graph.KindRole}); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "state.db")
	out, in, err := runSync(t, fakeProvider{result: provider.Result{
		Account: "111111111111", Graph: g, Snapshot: []byte("{}"),
		Limitations: []cloud.Limitation{{Region: "eu-west-1", Operation: "ec2:DescribeVpcs", Reason: "denied"}},
	}}, "--profile", "dev", "--region", "eu-west-1,us-east-1", "--db", db)
	if err != nil {
		t.Fatal(err)
	}
	if in.profile != "dev" || in.cloud != cloud.AWS || len(in.regions) != 2 {
		t.Errorf("sign in %+v", in)
	}
	for _, want := range []string{"aws account 111111111111", "1 resources, 0 links", "Could not read 1", "ec2:DescribeVpcs"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	saved, meta, err := s.Load(context.Background())
	if err != nil || saved.NodeCount() != 1 || meta.Account != "111111111111" || meta.Duration <= 0 || string(meta.Snapshot) != "{}" {
		t.Errorf("saved %v %+v", err, meta)
	}
}

func TestSyncFailureSavesNothing(t *testing.T) {
	db := filepath.Join(t.TempDir(), "state.db")
	if _, _, err := runSync(t, fakeProvider{err: errors.New("boom")}, "--db", db); err == nil {
		t.Fatal("no error")
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.Load(context.Background()); !errors.Is(err, store.ErrNoSnapshot) {
		t.Errorf("load: %v", err)
	}
}

func TestUnsupportedCloud(t *testing.T) {
	if _, err := openProvider(context.Background(), signIn{cloud: "nimbus"}); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Error(err)
	}
}
