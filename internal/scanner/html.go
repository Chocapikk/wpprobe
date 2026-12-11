// Copyright (c) 2025 Valentin Lobstein (Chocapikk) <balgogan@protonmail.com>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
// the Software, and to permit persons to whom the Software is furnished to do so,
// subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
// FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
// COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
// IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
// CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

package scanner

import (
	"bytes"
	"context"
	"io"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/Chocapikk/wpprobe/internal/http"
)

// isValidSlug checks if s matches (?i)[a-z][a-z0-9_-]* without regex overhead.
// It takes bytes because the caller reads them straight out of the tokenizer's
// buffer, where turning a candidate into a string just to reject it would be
// the bulk of the work.
func isValidSlug(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	c := s[0] | 0x20 // lowercase
	if c < 'a' || c > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i] | 0x20
		if (c >= 'a' && c <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-' {
			continue
		}
		return false
	}
	return true
}

// HTMLDiscoveryResult holds both plugins and themes discovered from HTML.
type HTMLDiscoveryResult struct {
	Plugins []string
	Themes  []string
}

func discoverFromHTML(ctx context.Context, target string, cfg http.Config) (HTMLDiscoveryResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	select {
	case <-ctx.Done():
		return HTMLDiscoveryResult{}, ctx.Err()
	default:
	}

	normalized := http.NormalizeURL(target)
	client := cfg.NewClient(5 * time.Second)

	pluginsSet := make(map[string]struct{})
	themesSet := make(map[string]struct{})

	pages := []string{"/", "/feed/", "/wp-content/uploads/"}
	for _, page := range pages {
		select {
		case <-ctx.Done():
			return HTMLDiscoveryResult{}, ctx.Err()
		default:
		}
		if body, err := client.GetWithContext(ctx, normalized+page); err == nil {
			_ = extractSlugsFromReader(strings.NewReader(body), pluginsSet, themesSet)
		}
	}

	plugins := make([]string, 0, len(pluginsSet))
	for slug := range pluginsSet {
		plugins = append(plugins, slug)
	}
	themes := make([]string, 0, len(themesSet))
	for slug := range themesSet {
		themes = append(themes, slug)
	}
	return HTMLDiscoveryResult{Plugins: plugins, Themes: themes}, nil
}

// discoverPluginsFromHTML is a compatibility wrapper that returns only plugins.
func discoverPluginsFromHTML(ctx context.Context, target string, cfg http.Config) ([]string, error) {
	result, err := discoverFromHTML(ctx, target, cfg)
	return result.Plugins, err
}

var (
	wpContentMarker = []byte("wp-content")
	pluginsDir      = []byte("plugins")
	themesDir       = []byte("themes")
)

// isSlugByte reports whether c may appear in a plugin or theme slug.
func isSlugByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

// hasFoldPrefix reports whether b starts with lower, ignoring the case of the
// ASCII letters of b. lower must be lowercase.
func hasFoldPrefix(b []byte, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// separatorLen returns the length of the path separator b starts with, or 0
// when b does not start with one.
//
// A page spells the slash of a path differently depending on where the path
// sits, and matching the plain form alone loses every plugin that is only
// referenced from one of the others:
//
//	/                    markup, CSS, plain text
//	\/  \\/  \\\/        JSON, and JSON nested in a JSON string
//	\u002F  \x2F         JavaScript string escapes
//	%2F  %252F           a URL carried in a query string, encoded once or more
//	&#47;  &#x2F;  &sol; a character reference that was not decoded (script text)
//	\  \\  %5C  &#92;    a Windows file path, as PHP prints it in a warning
//
// Exactly one separator is consumed, so "plugins//x" still has an empty slug.
func separatorLen(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	switch b[0] {
	case '/':
		return 1
	case '\\':
		n := 1
		for n < len(b) && b[n] == '\\' {
			n++
		}
		switch rest := b[n:]; {
		case len(rest) > 0 && rest[0] == '/':
			return n + 1
		case hasFoldPrefix(rest, "u002f"), hasFoldPrefix(rest, "u005c"):
			return n + 5
		case hasFoldPrefix(rest, "x2f"), hasFoldPrefix(rest, "x5c"):
			return n + 3
		case isEscape(rest, 'u', 4), isEscape(rest, 'x', 2):
			// The escape of some other character: the path does not go on.
			return 0
		}
		return n
	case '%':
		n := 1
		for hasFoldPrefix(b[n:], "25") {
			n += 2
		}
		if hasFoldPrefix(b[n:], "2f") || hasFoldPrefix(b[n:], "5c") {
			return n + 2
		}
	case '&':
		return slashReferenceLen(b)
	}
	return 0
}

// isEscape reports whether b starts with the letter of a JavaScript escape
// followed by its count of hexadecimal digits, as in u002D or x2D.
func isEscape(b []byte, letter byte, digits int) bool {
	if len(b) <= digits || b[0]|0x20 != letter {
		return false
	}
	for _, c := range b[1 : 1+digits] {
		if (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'f') {
			return false
		}
	}
	return true
}

// slashReferenceLen returns the length of the character reference for a slash
// or a backslash that b starts with, or 0. b starts with '&'.
func slashReferenceLen(b []byte) int {
	switch {
	case bytes.HasPrefix(b, []byte("&sol;")):
		return 5
	case bytes.HasPrefix(b, []byte("&bsol;")):
		return 6
	case len(b) < 2 || b[1] != '#':
		return 0
	}
	n := 2
	slash, backslash := "47;", "92;"
	if n < len(b) && (b[n] == 'x' || b[n] == 'X') {
		n++
		slash, backslash = "2f;", "5c;"
	}
	for n < len(b) && b[n] == '0' {
		n++
	}
	if hasFoldPrefix(b[n:], slash) || hasFoldPrefix(b[n:], backslash) {
		return n + 3
	}
	return 0
}

// endsSlug reports whether b, the bytes that follow a slug candidate, can come
// after a directory name: the end of the value, another separator, or a
// character that closes a URL or a quoted string. A dot does not, which keeps
// "plugins/index.php" from being read as a plugin named "index".
func endsSlug(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	switch b[0] {
	case '/', '\\', '%', '&', '"', '\'', '`', '?', '#', ')', ',', ';', '<', '>', ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

// extractSlugsFrom scans one attribute value, text run or comment for plugin
// and theme locations: "wp-content", a separator, "plugins" or "themes", a
// separator, then the slug. Looking for the marker first is what makes it
// cheap, since most of a page mentions wp-content nowhere. A string is only
// built for a candidate that passes validation and is being stored, so a page
// full of unrelated markup allocates nothing here.
func extractSlugsFrom(val []byte, pluginDest, themeDest map[string]struct{}) {
	for {
		idx := bytes.Index(val, wpContentMarker)
		if idx < 0 {
			return
		}
		val = val[idx+len(wpContentMarker):]

		rest := val
		n := separatorLen(rest)
		if n == 0 {
			continue
		}
		rest = rest[n:]

		dest := pluginDest
		switch {
		case bytes.HasPrefix(rest, pluginsDir):
			rest = rest[len(pluginsDir):]
		case bytes.HasPrefix(rest, themesDir):
			dest = themeDest
			rest = rest[len(themesDir):]
		default:
			continue
		}

		if n = separatorLen(rest); n == 0 {
			continue
		}
		rest = rest[n:]

		end := 0
		for end < len(rest) && isSlugByte(rest[end]) {
			end++
		}
		if isValidSlug(rest[:end]) && endsSlug(rest[end:]) {
			dest[string(rest[:end])] = struct{}{}
		}
	}
}

func extractSlugsFromReader(r io.Reader, pluginDest, themeDest map[string]struct{}) error {
	z := html.NewTokenizer(r)
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() == io.EOF {
				return nil
			}
			return z.Err()
		}

		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			// TagAttr walks the attributes in the tokenizer's own buffer.
			// z.Token() would allocate a Token and copy every name and value on
			// every tag, whether or not the tag mentions wp-content at all.
			_, hasAttr := z.TagName()
			for hasAttr {
				var val []byte
				_, val, hasAttr = z.TagAttr()
				extractSlugsFrom(val, pluginDest, themeDest)
			}
		case html.TextToken, html.CommentToken:
			// A comment is read like text: conditional comments wrap real
			// tags, and the CDATA sections that hold the content of a feed
			// reach an HTML tokenizer as comments.
			extractSlugsFrom(z.Text(), pluginDest, themeDest)
		}
	}
}
