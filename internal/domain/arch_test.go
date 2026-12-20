package domain_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestDomainHasNoLaravelImports enforces that the plain-Go domain layer does
// not import go.laravel.com or any of its subpackages.
func TestDomainHasNoLaravelImports(t *testing.T) {
	domainRoot, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("resolve domain root: %v", err)
	}

	fset := token.NewFileSet()
	err = filepath.WalkDir(domainRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Errorf("unquote import %s in %s: %v", imp.Path.Value, path, err)
				continue
			}
			if importPath == "go.laravel.com" || strings.HasPrefix(importPath, "go.laravel.com/") {
				rel, _ := filepath.Rel(domainRoot, path)
				t.Errorf("forbidden framework import %q in domain file %s", importPath, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk domain directory: %v", err)
	}
}

// TestRepositoryNeverImportsEngine enforces ADR-0029 / ADR-0034 / ADR-0037:
// the admin backend may import spec and core, never engine.
func TestRepositoryNeverImportsEngine(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	fset := token.NewFileSet()
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".tools" || name == "storage" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if importPath == "meshvpn.local/engine" || strings.HasPrefix(importPath, "meshvpn.local/engine/") {
				rel, _ := filepath.Rel(repoRoot, path)
				t.Errorf("forbidden engine import %q in %s", importPath, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}
}
