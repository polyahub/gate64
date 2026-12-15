// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package i18n

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"testing"
)

func TestFromRequest(t *testing.T) {
	for h, want := range map[string]Lang{
		"":                           EN,
		"en":                         EN,
		"en-US,en;q=0.9":             EN,
		"zh-CN":                      ZH,
		"zh":                         ZH,
		"ZH-cn":                      ZH,
		"zh-Hans-CN,zh;q=0.9,en;q=1": ZH,
		" zh-TW ; q=0.8, en":         ZH,
		"en-US,zh-CN;q=0.9":          EN, // the first language decides
		"zhx":                        EN,
		"fr":                         EN,
	} {
		r, _ := http.NewRequest("GET", "/", nil)
		if h != "" {
			r.Header.Set("Accept-Language", h)
		}
		if got := FromRequest(r); got != want {
			t.Errorf("Accept-Language %q: %v, want %v", h, got, want)
		}
	}
}

func TestText(t *testing.T) {
	m := T("line %d: %s", "第 %d 行：%s", 3, "x")
	if m.In(EN) != "line 3: x" || m.In(ZH) != "第 3 行：x" {
		t.Errorf("T: %+v", m)
	}
	if got := (Text{EN: "only English"}).In(ZH); got != "only English" {
		t.Errorf("a Text without Chinese in Chinese: %q", got)
	}
	if got := m.Both(); got != "line 3: x / 第 3 行：x" {
		t.Errorf("Both: %q", got)
	}
	if got := T("%s", "%s", "a").Both(); got != "a" {
		t.Errorf("Both of the same text twice: %q", got)
	}
	inner := T("rule %d", "规则 %d", 7)
	if got := T("about %s: %v", "关于%s：%v", inner, Errorf("bad", "错误")); got.EN != "about rule 7: bad" || got.ZH != "关于规则 7：错误" {
		t.Errorf("Text and Error arguments: %+v", got)
	}
}

func TestError(t *testing.T) {
	cause := fs.ErrNotExist
	err := fmt.Errorf("context: %w", Errorf("saving failed: %v", "保存失败：%v", cause))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Error("the cause is not wrapped")
	}
	if got := TextOf(err); got.EN != "saving failed: file does not exist" || got.ZH != "保存失败：file does not exist" {
		t.Errorf("TextOf: %+v", got)
	}
	if got := TextOf(errors.New("plain")); got.EN != "plain" || got.In(ZH) != "plain" {
		t.Errorf("TextOf a plain error: %+v", got)
	}
	if got := Errorf("x", "叉").Error(); got != "x" {
		t.Errorf("Error(): %q", got)
	}
}
