// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package i18n holds the two languages of the messages gate64 shows to
// administrators: English, the default, and Chinese.
package i18n

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Lang is a language of the admin backend.
type Lang int

const (
	EN Lang = iota // English, the default
	ZH             // Simplified Chinese
)

// FromRequest returns the language a request asks for: Chinese when the
// first language of its Accept-Language header is Chinese, otherwise
// English. The admin UI sends the language chosen in it; scripts that send
// nothing get English.
func FromRequest(r *http.Request) Lang {
	first, _, _ := strings.Cut(r.Header.Get("Accept-Language"), ",")
	tag, _, _ := strings.Cut(first, ";")
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "zh" || strings.HasPrefix(tag, "zh-") {
		return ZH
	}
	return EN
}

// Text is a message in English and Chinese.
type Text struct{ EN, ZH string }

// T returns the Text of two formats, both filled in with args as fmt.Sprintf
// does. An argument that is a Text, or an error with an Error in its chain,
// is filled in in the language of each format.
func T(en, zh string, args ...any) Text {
	if len(args) == 0 {
		return Text{EN: en, ZH: zh}
	}
	enArgs := make([]any, len(args))
	zhArgs := make([]any, len(args))
	for i, a := range args {
		enArgs[i], zhArgs[i] = a, a
		switch v := a.(type) {
		case Text:
			enArgs[i], zhArgs[i] = v.EN, v.In(ZH)
		case error:
			t := TextOf(v)
			enArgs[i], zhArgs[i] = t.EN, t.In(ZH)
		}
	}
	return Text{EN: fmt.Sprintf(en, enArgs...), ZH: fmt.Sprintf(zh, zhArgs...)}
}

// In returns the message in language l.
func (t Text) In(l Lang) string {
	if l == ZH && t.ZH != "" {
		return t.ZH
	}
	return t.EN
}

// Both returns the message in English and in Chinese, for the command line.
func (t Text) Both() string {
	if t.ZH == "" || t.ZH == t.EN {
		return t.EN
	}
	return t.EN + " / " + t.ZH
}

// Error is an error whose message is meant for administrators, in both
// languages. Its Error method returns the English message.
type Error struct {
	Msg   Text
	cause error
}

// Errorf returns an Error of two formats, both filled in with args. The
// first error among args is the error it wraps.
func Errorf(en, zh string, args ...any) *Error {
	e := &Error{Msg: T(en, zh, args...)}
	for _, a := range args {
		if err, ok := a.(error); ok {
			e.cause = err
			break
		}
	}
	return e
}

func (e *Error) Error() string { return e.Msg.EN }

func (e *Error) Unwrap() error { return e.cause }

// TextOf returns the message of err: that of the first Error in its chain,
// or else its own message, which is not translated.
func TextOf(err error) Text {
	var e *Error
	if errors.As(err, &e) {
		return e.Msg
	}
	return Text{EN: err.Error()}
}
