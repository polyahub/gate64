// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/polyahub/gate64/internal/nat64"
)

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303f) || (r >= 0xff00 && r <= 0xffef) {
			return true
		}
	}
	return false
}

var placeholder = regexp.MustCompile(`\{(\w+)\}`)

func placeholders(s string) []string {
	var out []string
	for _, m := range placeholder.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// forms returns the forms of a message: one string, or the "one" and
// "other" forms of an English message about a number.
func forms(t *testing.T, key string, raw json.RawMessage) []string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var plural map[string]string
	if err := json.Unmarshal(raw, &plural); err != nil || len(plural) != 2 || plural["one"] == "" || plural["other"] == "" {
		t.Errorf("%s: neither a text nor a pair of \"one\" and \"other\" texts: %s", key, raw)
		return nil
	}
	return []string{plural["one"], plural["other"]}
}

// dynamicPrefixes are the message groups app.js looks up by name: pages,
// translator drop reasons, audit actions and rule kinds.
var dynamicPrefixes = []string{"page.", "drop.", "audit.", "kind."}

// The two translation tables of the admin UI have the same messages with
// the same placeholders; the English one, the default, has no Chinese in
// it; the page and its script have no text of their own; and every message
// they ask for exists, and is asked for.
func TestTranslationTables(t *testing.T) {
	data, err := staticFS.ReadFile("static/assets/i18n.json")
	if err != nil {
		t.Fatal(err)
	}
	var tables map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &tables); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(tables)); !slices.Equal(got, []string{"en", "zh"}) {
		t.Fatalf("languages %v", got)
	}
	en, zh := tables["en"], tables["zh"]
	for key := range zh {
		if _, ok := en[key]; !ok {
			t.Errorf("%s: only in Chinese", key)
		}
	}
	for key, raw := range en {
		zhRaw, ok := zh[key]
		if !ok {
			t.Errorf("%s: no Chinese", key)
			continue
		}
		zhForms := forms(t, key, zhRaw)
		if len(zhForms) != 1 || strings.TrimSpace(zhForms[0]) == "" {
			t.Errorf("%s: the Chinese must be one text: %s", key, zhRaw)
			continue
		}
		want := placeholders(zhForms[0])
		for _, f := range forms(t, key, raw) {
			if got := placeholders(f); !slices.Equal(got, want) {
				t.Errorf("%s: placeholders %v in English, %v in Chinese", key, got, want)
			}
			// The language switch speaks the language it switches to.
			if hasHan(f) && !strings.HasPrefix(key, "lang.") {
				t.Errorf("%s: Chinese in the English text %q", key, f)
			}
		}
	}

	// app.js and index.html: all their texts come from the tables.
	js, err := staticFS.ReadFile("static/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range map[string][]byte{"app.js": js, "index.html": html} {
		for i, line := range strings.Split(string(src), "\n") {
			if hasHan(line) {
				t.Errorf("%s:%d: Chinese outside the tables: %s", name, i+1, strings.TrimSpace(line))
			}
		}
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`\btn?\('([^']+)'`).FindAllStringSubmatch(string(js), -1) {
		used[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`data-i18n(?:-aria-label)?="([^"]+)"`).FindAllStringSubmatch(string(html), -1) {
		used[m[1]] = true
	}
	if len(used) < 100 {
		t.Fatalf("found only %d messages in app.js and index.html: is the search wrong?", len(used))
	}
	for key := range used {
		if _, ok := en[key]; !ok {
			t.Errorf("%s: asked for, but not in the tables", key)
		}
	}
	for key := range en {
		dynamic := slices.ContainsFunc(dynamicPrefixes, func(p string) bool { return strings.HasPrefix(key, p) })
		if !used[key] && !dynamic {
			t.Errorf("%s: in the tables, but never asked for", key)
		}
	}

	// Every reason the translator drops packets for has a label.
	for reason := range new(nat64.Stats).Drops() {
		if _, ok := en["drop."+reason]; !ok {
			t.Errorf("drop reason %q has no label", reason)
		}
	}
}
