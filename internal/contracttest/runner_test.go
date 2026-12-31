package contracttest

import (
	"path/filepath"
	"testing"
)

func TestCorpus(t *testing.T) {
	dir := filepath.Join("..", "..", "contracts", "v1")
	report, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Positive == 0 || report.Negative == 0 || report.Scenarios == 0 {
		t.Fatalf("incomplete corpus: %+v", report)
	}
	t.Logf("positive=%d negative=%d scenarios=%d", report.Positive, report.Negative, report.Scenarios)
}
