package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The store's rules about transactions are properties of its source, so this
// test reads the source. It covers the non-test files of this package and of
// the entitlements package, whose helpers run inside the store's
// transactions.

var (
	modifiesData = regexp.MustCompile(`(?is)\b(insert\s+into|update\s+[a-z_."]+\s+(as\s+[a-z_]+\s+)?set|delete\s+from|truncate\s|merge\s+into)\b`)
	takesLock    = regexp.MustCompile(`(?is)\bfor\s+(no\s+key\s+update|key\s+share|update|share)\b|\block\s+table\b|\bpg_(try_)?advisory`)
	skipsLocked  = regexp.MustCompile(`(?is)\bskip\s+locked\b`)
)

// keptLocks are the locks two holders of the shared installation lock still
// take against each other, by function, with the reason one statement cannot
// settle it. Everything else is settled by the installation lock (door.go).
var keptLocks = map[string]string{}

type lintedFunc struct {
	file     string
	name     string
	decl     *ast.FuncDecl
	literals []string
}

func lintedFuncs(t *testing.T) (*token.FileSet, []lintedFunc, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	var funcs []lintedFunc
	var files []*ast.File
	for _, dir := range []string{".", "../entitlements"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				linted := lintedFunc{file: name, name: fn.Name.Name, decl: fn}
				ast.Inspect(fn, func(n ast.Node) bool {
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if text, err := strconv.Unquote(lit.Value); err == nil {
							linted.literals = append(linted.literals, text)
						}
					}
					return true
				})
				funcs = append(funcs, linted)
			}
		}
	}
	return fset, funcs, files
}

func fileOf(fset *token.FileSet, node ast.Node) string {
	return filepath.Base(fset.Position(node.Pos()).Filename)
}

// Transactions begin in door.go and nowhere else, and nothing else holds the
// database handle.
func TestOnlyTheDoorBeginsTransactions(t *testing.T) {
	fset, _, files := lintedFuncs(t)
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || fileOf(fset, sel) == "door.go" {
				return true
			}
			switch sel.Sel.Name {
			case "BeginTx", "Begin", "Conn":
				t.Errorf("%s: %s outside door.go: begin every transaction through transact or within", fset.Position(sel.Pos()), sel.Sel.Name)
			case "db":
				t.Errorf("%s: the database handle is used outside door.go: use a door mode, or s.one() for a single read", fset.Position(sel.Pos()))
			}
			return true
		})
	}
}

func hasTransaction(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.StarExpr:
			if sel, ok := node.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Tx" {
				found = true
			}
		case *ast.CallExpr:
			switch callee := node.Fun.(type) {
			case *ast.Ident:
				found = found || callee.Name == "within"
			case *ast.SelectorExpr:
				found = found || callee.Sel.Name == "transact"
			}
		}
		return !found
	})
	return found
}

func callsOne(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "one" && len(call.Args) == 0 {
				found = true
			}
		}
		return !found
	})
	return found
}

// A statement that modifies data is written only where a transaction is in
// reach (the function takes a *sql.Tx or opens one through the door), and
// never in a function that reads through s.one(), which has no transaction.
func TestWritesHappenOnlyInsideADoorTransaction(t *testing.T) {
	_, funcs, _ := lintedFuncs(t)
	for _, fn := range funcs {
		if fn.file == "door.go" {
			continue
		}
		writes := false
		for _, literal := range fn.literals {
			writes = writes || modifiesData.MatchString(literal)
		}
		if !writes {
			continue
		}
		if !hasTransaction(fn.decl) {
			t.Errorf("%s: %s holds a statement that modifies data but no transaction: take a *sql.Tx or open a door mode", fn.file, fn.name)
		}
		if callsOne(fn.decl) {
			t.Errorf("%s: %s modifies data and also reads through s.one(): a write and its reads share the transaction", fn.file, fn.name)
		}
	}
}

// The installation lock replaces the row locks writers took against each
// other. A statement may still claim work with SKIP LOCKED; any other lock
// outside door.go is listed in keptLocks with its reason.
func TestWritersTakeNoLocksOfTheirOwn(t *testing.T) {
	_, funcs, _ := lintedFuncs(t)
	seen := map[string]bool{}
	for _, fn := range funcs {
		if fn.file == "door.go" {
			continue
		}
		for _, literal := range fn.literals {
			if !takesLock.MatchString(literal) || skipsLocked.MatchString(literal) {
				continue
			}
			seen[fn.name] = true
			if keptLocks[fn.name] == "" {
				t.Errorf("%s: %s takes a lock of its own (%q): the installation lock settles it, or name the reason in keptLocks", fn.file, fn.name, firstLine(literal))
			}
		}
	}
	for name := range keptLocks {
		if !seen[name] {
			t.Errorf("keptLocks names %s, which takes no lock any more", name)
		}
	}
}

func firstLine(text string) string {
	text = strings.TrimSpace(text)
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	return text
}
