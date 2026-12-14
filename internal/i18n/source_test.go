// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// pairFuncs take an English format and then a Chinese one.
var pairFuncs = map[string]bool{"T": true, "Errorf": true, "invalid": true}

// bilingualFiles may hold Chinese text anywhere: the command line prompts
// in both languages at once.
var bilingualFiles = map[string]bool{"cmd/gate64/main.go": true}

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303f) || (r >= 0xff00 && r <= 0xffef) {
			return true
		}
	}
	return false
}

var verb = regexp.MustCompile(`%(\[\d+\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z%]`)

func verbs(s string) []string {
	var out []string
	for _, v := range verb.FindAllString(s, -1) {
		if v != "%%" {
			out = append(out, v)
		}
	}
	return out
}

// Chinese text in the program must come with its English: as the second of
// the two formats given to T, Errorf or invalid. Everything else a user can
// see is English, and the admin UI's texts live in its translation tables.
func TestNoUntranslatedChinese(t *testing.T) {
	root := filepath.Join("..", "..")
	pairs := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		allowed := map[*ast.BasicLit]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			var name string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			}
			if !pairFuncs[name] {
				return true
			}
			enLit, ok1 := call.Args[0].(*ast.BasicLit)
			zhLit, ok2 := call.Args[1].(*ast.BasicLit)
			if !ok1 || !ok2 || enLit.Kind != token.STRING || zhLit.Kind != token.STRING {
				return true
			}
			en, _ := strconv.Unquote(enLit.Value)
			zh, _ := strconv.Unquote(zhLit.Value)
			pos := fset.Position(call.Pos())
			pairs++
			if hasHan(en) {
				t.Errorf("%s:%d: the English text has Chinese in it: %q", rel, pos.Line, en)
			}
			if strings.TrimSpace(zh) == "" {
				t.Errorf("%s:%d: no Chinese text", rel, pos.Line)
			}
			if !slices.Equal(verbs(en), verbs(zh)) {
				t.Errorf("%s:%d: the formats do not match: %q and %q", rel, pos.Line, en, zh)
			}
			allowed[zhLit] = true
			return true
		})
		if bilingualFiles[rel] {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING && !allowed[lit] {
				if s, _ := strconv.Unquote(lit.Value); hasHan(s) {
					t.Errorf("%s:%d: Chinese text without its English: %s", rel, fset.Position(lit.Pos()).Line, lit.Value)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pairs == 0 {
		t.Error("found no translated texts: is the walk looking at the right files?")
	}
}
