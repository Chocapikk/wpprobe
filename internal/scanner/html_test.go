// html_test.go
// Tests for HTML‐based plugin discovery functions.

package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	wphttp "github.com/Chocapikk/wpprobe/internal/http"
)

func sortedSlice(ss []string) []string {
	s := append([]string(nil), ss...)
	sort.Strings(s)
	return s
}

func TestExtractSlugsFromReader(t *testing.T) {
	tests := []struct {
		name       string
		html       string
		wantSlugs  []string
		wantThemes []string
	}{
		{
			name: "Single plugin in href",
			html: `<html><head>
				<link rel="stylesheet" href="https://example.com/wp-content/plugins/pluginA/style.css" />
			</head><body></body></html>`,
			wantSlugs: []string{"pluginA"},
		},
		{
			name: "Multiple plugins in href and src",
			html: `<html><body>
				<img src="/wp-content/plugins/pluginB/images/img.png" />
				<a href="http://foo/wp-content/plugins/pluginC/file.php"></a>
			</body></html>`,
			wantSlugs: []string{"pluginB", "pluginC"},
		},
		{
			name: "Duplicate slugs and nested paths",
			html: `<html><body>
				<script src="/wp-content/plugins/pluginA/js/app.js"></script>
				<link href="/wp-content/plugins/pluginA/css/app.css" rel="stylesheet">
				<img src="/some/other/path/pluginA/wp-content/plugins/pluginD/img.jpg">
			</body></html>`,
			wantSlugs: []string{"pluginA", "pluginD"},
		},
		{
			name:      "No plugin references",
			html:      `<html><body><p>No plugins here</p></body></html>`,
			wantSlugs: []string{},
		},
		{
			name:      "Uploaded files are not plugins",
			html:      `<img src="/wp-content/uploads/media-library/photo.jpg">`,
			wantSlugs: []string{},
		},
		{
			name: "Malformed attributes",
			html: `<html><body>
				<a href="wp-content/plugins//style.css"></a>
				<a href="/wp-content/plugins/"></a>
			</body></html>`,
			wantSlugs: []string{},
		},
		{
			name: "Theme in inline style block",
			html: `<html><head><style id="wp-webfonts-inline-css">
				@font-face{font-family:"DM Sans";src:url('/wp-content/themes/twentytwentythree/assets/fonts/dm-sans/DMSans-Regular.woff2') format('woff2');}
			</style></head><body></body></html>`,
			wantThemes: []string{"twentytwentythree"},
		},
		{
			name: "Theme in link attribute",
			html: `<html><head>
				<link rel="stylesheet" href="/wp-content/themes/flavor/style.css" />
			</head><body></body></html>`,
			wantThemes: []string{"flavor"},
		},
		{
			name: "Plugins and themes mixed in attributes and text",
			html: `<html><head>
				<link rel="stylesheet" href="/wp-content/plugins/jetpack/css/style.css" />
				<style>body{background:url('/wp-content/themes/flavor/img/bg.png')}</style>
			</head><body>
				<script src="/wp-content/plugins/woocommerce/js/app.js"></script>
			</body></html>`,
			wantSlugs:  []string{"jetpack", "woocommerce"},
			wantThemes: []string{"flavor"},
		},
		{
			name: "Plugin in inline script text",
			html: `<html><body>
				<script>var img = "/wp-content/plugins/hidden-plugin/img.png";</script>
			</body></html>`,
			wantSlugs: []string{"hidden-plugin"},
		},
		{
			name: "Escaped plugin and theme paths in inline script JSON",
			html: `<html><head>
				<script id="theme-js-extra">var themeSettings = {"assetsUrl":"https:\/\/example.com\/wp-content\/themes\/flavor\/assets\/","ajaxUrl":"https:\/\/example.com\/wp-admin\/admin-ajax.php"};</script>
				<script id="plugin-js-extra">var pluginData = {"iconUrl":"https:\/\/example.com\/wp-content\/plugins\/hidden-plugin\/img\/icon.svg"};</script>
			</head><body></body></html>`,
			wantSlugs:  []string{"hidden-plugin"},
			wantThemes: []string{"flavor"},
		},
		{
			name: "Malformed escaped paths",
			html: `<html><body>
				<script>var a = "wp-content\/plugins\/\/style.css"; var b = "wp-content\/themes\/";</script>
			</body></html>`,
			wantSlugs: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugins := make(map[string]struct{})
			themes := make(map[string]struct{})
			err := extractSlugsFromReader(strings.NewReader(tt.html), plugins, themes)
			if err != nil {
				t.Fatalf("extractSlugsFromReader returned error: %v", err)
			}

			var gotPlugins []string
			for slug := range plugins {
				gotPlugins = append(gotPlugins, slug)
			}
			gotPlugins = sortedSlice(gotPlugins)
			wantPlugins := sortedSlice(tt.wantSlugs)
			if !reflect.DeepEqual(gotPlugins, wantPlugins) {
				t.Errorf("plugins = %v, want %v", gotPlugins, wantPlugins)
			}

			var gotThemes []string
			for slug := range themes {
				gotThemes = append(gotThemes, slug)
			}
			gotThemes = sortedSlice(gotThemes)
			wantThemes := sortedSlice(tt.wantThemes)
			if !reflect.DeepEqual(gotThemes, wantThemes) {
				t.Errorf("themes = %v, want %v", gotThemes, wantThemes)
			}
		})
	}
}

// TestExtractSlugsEncodings covers the ways a page can spell the same path.
// Each row is one spelling seen in real pages; the plain one is there so that
// the table reads as a whole.
func TestExtractSlugsEncodings(t *testing.T) {
	tests := []struct {
		name        string
		html        string
		wantPlugins []string
		wantThemes  []string
	}{
		{
			name:        "plain",
			html:        `<link href="https://e.com/wp-content/plugins/foo/a.css">`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "JSON in a script",
			html:        `<script>var a={"u":"https:\/\/e.com\/wp-content\/plugins\/foo\/a.js"};</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "JSON in an attribute",
			html:        `<div data-s="{&quot;u&quot;:&quot;https:\/\/e.com\/wp-content\/themes\/bar\/a.js&quot;}"></div>`,
			wantThemes:  []string{"bar"},
			wantPlugins: []string{},
		},
		{
			name:        "JSON nested in a JSON string",
			html:        `<script>var a="{\"u\":\"https:\\\/\\\/e.com\\\/wp-content\\\/plugins\\\/foo\\\/a.js\"}";</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "doubled backslash before the slash",
			html:        `<script>var a="https:\\/\\/e.com\\/wp-content\\/plugins\\/foo\\/a.js";</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "escaped and plain slashes mixed",
			html:        `<script>var a="wp-content\/plugins/foo\/a.js";</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "percent-encoded, upper case",
			html:        `<a href="https://s.com/share?u=https%3A%2F%2Fe.com%2Fwp-content%2Fplugins%2Ffoo%2Fa.png">x</a>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "percent-encoded, lower case",
			html:        `<img src="/_next/image?url=https%3a%2f%2fe.com%2fwp-content%2fthemes%2fbar%2fa.png">`,
			wantThemes:  []string{"bar"},
			wantPlugins: []string{},
		},
		{
			name:        "percent-encoded twice",
			html:        `<a href="/r?to=%252Fwp-content%252Fplugins%252Ffoo%252Fa.png">x</a>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "percent-encoded, slug ends the value",
			html:        `<a href="?r=%2Fwp-content%2Fplugins%2Ffoo">x</a>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "unicode escape",
			html:        `<script>var a="https:\u002F\u002Fe.com\u002Fwp-content\u002Fplugins\u002Ffoo\u002Fa.js";</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "hex escape",
			html:        `<script>var a='https:\x2F\x2Fe.com\x2Fwp-content\x2Fplugins\x2Ffoo\x2Fa.js';</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "character references left undecoded in a script",
			html:        `<script>var a="e.com&#47;wp-content&#x2F;plugins&sol;foo&#047;a.js";</script>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "Windows path in a PHP warning",
			html:        `<b>Warning</b>: x in <b>C:\inetpub\wwwroot\wp-content\plugins\foo\foo.php</b> on line <b>3</b>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "Windows path in JSON",
			html:        `<script>var e={"file":"C:\\inetpub\\wp-content\\themes\\bar\\functions.php"};</script>`,
			wantThemes:  []string{"bar"},
			wantPlugins: []string{},
		},
		{
			name:        "conditional comment",
			html:        `<!--[if lt IE 9]><script src="https://e.com/wp-content/themes/bar/html5.js"></script><![endif]-->`,
			wantThemes:  []string{"bar"},
			wantPlugins: []string{},
		},
		{
			name:        "comment left by a cache plugin",
			html:        `<!-- minified /wp-content/plugins/foo/x.css -->`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "CDATA section of a feed",
			html:        `<rss><channel><item><description><![CDATA[<img src="https://e.com/wp-content/plugins/foo/a.png">]]></description></item></channel></rss>`,
			wantPlugins: []string{"foo"},
		},
		{
			name:        "slug closed by a quote",
			html:        `<script>var dir="wp-content/plugins/foo", t='wp-content/themes/bar';</script>`,
			wantPlugins: []string{"foo"},
			wantThemes:  []string{"bar"},
		},
		{
			name:        "slug closed by a query string or a fragment",
			html:        `<script>var a="wp-content/plugins/foo?x=1", b="wp-content/themes/bar#top";</script>`,
			wantPlugins: []string{"foo"},
			wantThemes:  []string{"bar"},
		},
		{
			name:        "slug closed by a CSS parenthesis",
			html:        `<style>@import url(/wp-content/themes/bar);</style>`,
			wantThemes:  []string{"bar"},
			wantPlugins: []string{},
		},
		{
			name:        "several paths in one query string",
			html:        `<script src="/min/?f=wp-content/plugins/foo/a.js,wp-content/plugins/baz/b.js"></script>`,
			wantPlugins: []string{"baz", "foo"},
		},
		{
			name:        "a file in the plugins directory is not a plugin",
			html:        `<a href="/wp-content/plugins/index.php"></a><a href="/wp-content/plugins/hello.php?x"></a>`,
			wantPlugins: []string{},
		},
		{
			name:        "empty slug in every spelling",
			html:        `<script>var a="wp-content\/plugins\/\/x.css", b="wp-content%2Fplugins%2F%2Fx", c="wp-content\\plugins\\";</script>`,
			wantPlugins: []string{},
		},
		{
			name:        "other directories of wp-content",
			html:        `<img src="/wp-content/uploads/plugins/a.png"><link href="/wp-content/mu-plugins/foo/a.css"><link href="/wp-content/plugins-old/foo/a.css">`,
			wantPlugins: []string{},
		},
		{
			name:        "wp-content without a separator",
			html:        `<p>wp-contentplugins/foo/ and wp-content plugins/foo/ and wp-content%2Gplugins/foo/</p>`,
			wantPlugins: []string{},
		},
		{
			name:        "slug followed by something that is not a path",
			html:        `<p>wp-content/plugins/foo=bar and wp-content/plugins/9lives/ and wp-content/plugins/foo.bar/</p>`,
			wantPlugins: []string{},
		},
		{
			name:        "escape of a character that is not a slash",
			html:        `<script>var a="wp-content\/plugins\u002Dfoo\/a.js", b="wp-content\x2Dplugins\/foo\/";</script>`,
			wantPlugins: []string{},
		},
		{
			name:        "truncated escapes at the end of the value",
			html:        `<a href="wp-content\"></a><a href="wp-content%2"></a><a href="wp-content&#"></a><a href="wp-content%25"></a>`,
			wantPlugins: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plugins := make(map[string]struct{})
			themes := make(map[string]struct{})
			if err := extractSlugsFromReader(strings.NewReader(tt.html), plugins, themes); err != nil {
				t.Fatalf("extractSlugsFromReader returned error: %v", err)
			}

			gotPlugins := make([]string, 0, len(plugins))
			for slug := range plugins {
				gotPlugins = append(gotPlugins, slug)
			}
			if got, want := sortedSlice(gotPlugins), sortedSlice(tt.wantPlugins); !reflect.DeepEqual(got, want) {
				t.Errorf("plugins = %v, want %v", got, want)
			}

			gotThemes := make([]string, 0, len(themes))
			for slug := range themes {
				gotThemes = append(gotThemes, slug)
			}
			if got, want := sortedSlice(gotThemes), sortedSlice(tt.wantThemes); !reflect.DeepEqual(got, want) {
				t.Errorf("themes = %v, want %v", got, want)
			}
		})
	}
}

// FuzzExtractSlugsFrom checks that no input makes the matcher read past the
// value it was given, and that whatever it stores is a valid slug.
func FuzzExtractSlugsFrom(f *testing.F) {
	for _, seed := range []string{
		`wp-content/plugins/foo/`,
		`wp-content\/themes\/bar\/`,
		`wp-content\\\/plugins\\\/foo`,
		`wp-content%252Fplugins%2ffoo%2F`,
		`wp-content\u002Fplugins\x2Ffoo`,
		`wp-content&#x002F;plugins&sol;foo&#47;`,
		`wp-content\plugins\foo\`,
		`wp-content\`, `wp-content%`, `wp-content%25`, `wp-content&#x0`, `wp-content/plugins\u00`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, val []byte) {
		plugins := make(map[string]struct{})
		themes := make(map[string]struct{})
		extractSlugsFrom(val, plugins, themes)
		for _, found := range []map[string]struct{}{plugins, themes} {
			for slug := range found {
				if !isValidSlug([]byte(slug)) {
					t.Errorf("stored an invalid slug %q from %q", slug, val)
				}
			}
		}
	})
}

func TestDiscoverPluginsFromHTML(t *testing.T) {
	const sampleHTML = `<!DOCTYPE html>
<html>
<head>
	<link rel="stylesheet" href="/wp-content/plugins/pluginX/css/style.css">
	<script src="http://host/wp-content/plugins/pluginY/js/app.js"></script>
</head>
<body>
	<img src="/wp-content/plugins/pluginZ/images/pic.png" alt="image">
	<a href="/some/other/path"></a>
</body>
</html>`

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleHTML))
	}))
	defer ts.Close()

	slugs, err := discoverPluginsFromHTML(context.TODO(), ts.URL, wphttp.Config{MaxRedirects: -1})
	if err != nil {
		t.Fatalf("discoverPluginsFromHTML returned error: %v", err)
	}

	got := sortedSlice(slugs)
	want := sortedSlice([]string{"pluginX", "pluginY", "pluginZ"})

	if !reflect.DeepEqual(got, want) {
		t.Errorf("discoverPluginsFromHTML = %v, want %v", got, want)
	}
}
