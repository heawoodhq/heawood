package cloud

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Everything outside pkg/providers and cmd must work for any cloud, so it may
// not depend on one provider's code or SDK.
func TestCoreDoesNotDependOnAProvider(t *testing.T) {
	banned := []string{
		"github.com/heawoodhq/heawood/pkg/providers",
		"github.com/aws/",
		"github.com/Azure/",
		"cloud.google.com/",
		"google.golang.org/api",
	}
	checked := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && d.Name() == "providers":
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go"):
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		checked++
		for _, imp := range file.Imports {
			name := strings.Trim(imp.Path.Value, `"`)
			for _, prefix := range banned {
				if strings.HasPrefix(name, prefix) {
					t.Errorf("%s imports %s", path, name)
				}
			}
		}
		return nil
	})
	if err != nil || checked < 5 {
		t.Fatalf("checked %d files: %v", checked, err)
	}
}

func TestLimitationString(t *testing.T) {
	got := Limitation{Region: "global", Operation: "op", Reason: "why"}.String()
	if got != "global op: why" {
		t.Error(got)
	}
}
