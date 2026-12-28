package webui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestHandlerServesOnlyEmbeddedAssets(t *testing.T) {
	tests := []struct {
		path, contentType, cache string
	}{
		{"/", "text/html; charset=utf-8", "no-store"},
		{"/assets/styles.css", "text/css; charset=utf-8", "no-cache"},
		{"/assets/app.js", "application/javascript; charset=utf-8", "no-cache"},
	}
	h := Handler()
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				req := httptest.NewRequest(method, tc.path, nil)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s %s: status %d", method, tc.path, rec.Code)
				}
				assertHeader(t, rec, "Content-Type", tc.contentType)
				assertHeader(t, rec, "Cache-Control", tc.cache)
				assertSecurityHeaders(t, rec)
				if method == http.MethodHead && rec.Body.Len() != 0 {
					t.Fatalf("HEAD %s wrote %d body bytes", tc.path, rec.Body.Len())
				}
				if method == http.MethodGet {
					if rec.Body.Len() == 0 {
						t.Fatalf("GET %s returned empty asset", tc.path)
					}
					assertAssetSecurity(t, tc.path, rec.Body.String())
				}
			}
		})
	}
}

func assertAssetSecurity(t *testing.T, path, body string) {
	t.Helper()
	if path == "/" {
		body = html.UnescapeString(body)
		// The embedded SVG favicon's namespace identifies XML, not a network request.
		svgNamespace := regexp.MustCompile(`\bxmlns\s*=\s*["']http://www\.w3\.org/2000/svg["']`)
		body = svgNamespace.ReplaceAllString(body, "")
	}
	// Check absolute URLs and scheme-relative references in HTML, CSS and JS.
	remote := regexp.MustCompile("(?i)(?:[a-z][a-z0-9+.-]*:|[\"'`(=,]\\s*)//[^/\\s]")
	if match := remote.FindString(body); match != "" {
		t.Errorf("%s contains an external reference starting with %q", path, match)
	}

	switch path {
	case "/":
		inline := regexp.MustCompile(`(?i)<style\b|\s(?:on[a-z]+|style|srcdoc)\s*=|\bjavascript\s*:`)
		if match := inline.FindString(body); match != "" {
			t.Errorf("inline code in app shell: %q", match)
		}
		// Every script must load a local asset and have an empty body.
		starts := regexp.MustCompile(`(?i)<script\b`).FindAllStringIndex(body, -1)
		local := regexp.MustCompile(`(?i)^<script\b[^>]*\ssrc\s*=\s*["']?/assets/[^\s"'<>]+["']?[^>]*>\s*</script\s*>`)
		if len(starts) == 0 {
			t.Error("app shell does not load a script")
		}
		for _, start := range starts {
			if !local.MatchString(body[start[0]:]) {
				t.Errorf("inline or non-local script at byte %d", start[0])
			}
		}
	case "/assets/app.js":
		unsafeDOM := regexp.MustCompile(`(?i)\b(?:innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|srcdoc)\b|` +
			`\bdocument\s*\.\s*writeln?\s*\(|\bsetAttribute\s*\(\s*["']on[a-z]+["']|\bjavascript\s*:`)
		if match := unsafeDOM.FindString(body); match != "" {
			t.Errorf("unsafe HTML construction or inline code in %s: %q", path, match)
		}
	}
}

func TestHandlerDoesNotFallbackUnknownPaths(t *testing.T) {
	for _, path := range []string{"/missing", "/assets/", "/assets/app.js/", "/api/v1/overview"} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: expected 404, got %d", path, rec.Code)
		}
		assertSecurityHeaders(t, rec)
		assertHeader(t, rec, "Cache-Control", "no-store")
		if strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Errorf("GET %s unexpectedly served the app shell", path)
		}
	}
}

func TestHandlerRejectsMethods(t *testing.T) {
	for _, path := range []string{"/", "/assets/app.js", "/not-found"} {
		rec := httptest.NewRecorder()
		Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: expected 405, got %d", path, rec.Code)
		}
		assertHeader(t, rec, "Allow", "GET, HEAD")
		assertSecurityHeaders(t, rec)
	}
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	// Keep the expected policy independent of the handler's configuration.
	const wantCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
	assertHeader(t, rec, "Content-Security-Policy", wantCSP)
	assertHeader(t, rec, "X-Content-Type-Options", "nosniff")
	assertHeader(t, rec, "X-Frame-Options", "DENY")
	assertHeader(t, rec, "Referrer-Policy", "no-referrer")
}

func assertHeader(t *testing.T, rec *httptest.ResponseRecorder, name, want string) {
	t.Helper()
	if got := rec.Result().Header.Values(name); len(got) != 1 || got[0] != want {
		t.Errorf("header %s: got %q, want %q", name, got, want)
	}
}

func fetchAsset(t *testing.T, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status %d", path, rec.Code)
	}
	return rec.Body.String()
}

var (
	cssParenOpenRe  = regexp.MustCompile(`\s*\(\s*`)
	cssParenCloseRe = regexp.MustCompile(`\s*\)`)
	cssColonRe      = regexp.MustCompile(`\s*:\s*`)
	cssCommaRe      = regexp.MustCompile(`\s*,\s*`)
	cssMinMax01frRe = regexp.MustCompile(`minmax\(\s*0\s*,\s*1fr\s*\)`)
	cssBare1frRe    = regexp.MustCompile(`\b1fr\b`)
	cssImportRe     = regexp.MustCompile(`(?i)@import\b`)
	cssExternalURL  = regexp.MustCompile(`(?i)\burl\(\s*["']?\s*(?:https?:|//)`)
)

func stripCSSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	var quote byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += end + 3
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func findMatchingBrace(src string, openIdx int) int {
	depth := 1
	var quote byte
	for i := openIdx + 1; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(src) {
				i++
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func normalizeCSSSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func normalizeMediaQuery(prelude string) string {
	q := normalizeCSSSpace(strings.ToLower(prelude))
	q = cssParenOpenRe.ReplaceAllString(q, " (")
	q = cssParenCloseRe.ReplaceAllString(q, ")")
	q = cssColonRe.ReplaceAllString(q, ": ")
	q = cssCommaRe.ReplaceAllString(q, ", ")
	return strings.TrimSpace(q)
}

func splitTopLevel(src string, sep byte) []string {
	var parts []string
	start, paren, bracket := 0, 0, 0
	var quote byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(src) {
				i++
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case '(':
			paren++
		case ')':
			if paren > 0 {
				paren--
			}
		case '[':
			bracket++
		case ']':
			if bracket > 0 {
				bracket--
			}
		default:
			if ch == sep && paren == 0 && bracket == 0 {
				if part := strings.TrimSpace(src[start:i]); part != "" {
					parts = append(parts, part)
				}
				start = i + 1
			}
		}
	}
	if part := strings.TrimSpace(src[start:]); part != "" {
		parts = append(parts, part)
	}
	return parts
}

func parseCSSDeclarations(body string) map[string]string {
	decls := make(map[string]string)
	for _, entry := range splitTopLevel(body, ';') {
		colon := strings.IndexByte(entry, ':')
		if colon <= 0 {
			continue
		}
		prop := strings.ToLower(strings.TrimSpace(entry[:colon]))
		val := normalizeCSSSpace(strings.ToLower(entry[colon+1:]))
		decls[prop] = val
	}
	return decls
}

// parseCSSBlocks parses top-level ("") and @media-scoped CSS rules into
// scope -> selector -> property -> normalized value maps.
func parseCSSBlocks(css string) map[string]map[string]map[string]string {
	blocks := make(map[string]map[string]map[string]string)
	parseCSSRuleList(stripCSSComments(css), "", blocks)
	return blocks
}

func parseCSSRuleList(src, scope string, out map[string]map[string]map[string]string) {
	pos := 0
	for pos < len(src) {
		for pos < len(src) && strings.ContainsRune(" \t\n\r;", rune(src[pos])) {
			pos++
		}
		if pos >= len(src) {
			break
		}
		start := pos
		var quote byte
		for pos < len(src) {
			ch := src[pos]
			if quote != 0 {
				if ch == '\\' && pos+1 < len(src) {
					pos += 2
					continue
				}
				if ch == quote {
					quote = 0
				}
				pos++
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				pos++
				continue
			}
			if ch == '{' || ch == ';' {
				break
			}
			pos++
		}
		if pos >= len(src) {
			break
		}
		if src[pos] == ';' {
			pos++
			continue
		}
		prelude := normalizeCSSSpace(src[start:pos])
		closeIdx := findMatchingBrace(src, pos)
		if closeIdx < 0 {
			break
		}
		body := src[pos+1 : closeIdx]
		pos = closeIdx + 1
		if strings.HasPrefix(strings.ToLower(prelude), "@media") {
			mq := normalizeMediaQuery(prelude)
			if scope != "" {
				mq = scope + " && " + mq
			}
			parseCSSRuleList(body, mq, out)
			continue
		}
		if strings.HasPrefix(prelude, "@") {
			// Skip @keyframes, @container, etc. so inner rules cannot pollute top-level selectors.
			continue
		}
		decls := parseCSSDeclarations(body)
		if len(decls) == 0 {
			continue
		}
		if out[scope] == nil {
			out[scope] = make(map[string]map[string]string)
		}
		for _, sel := range splitTopLevel(prelude, ',') {
			normSel := normalizeCSSSpace(sel)
			if out[scope][normSel] == nil {
				out[scope][normSel] = make(map[string]string)
			}
			for prop, val := range decls {
				out[scope][normSel][prop] = val
			}
		}
	}
}

func assertDecl(t *testing.T, blocks map[string]map[string]map[string]string, scope, selector, prop, want string) {
	t.Helper()
	got := blocks[scope][selector][prop]
	if got != want {
		scopeName := scope
		if scopeName == "" {
			scopeName = "top-level"
		}
		t.Errorf("%s %q declaration %s: got %q, want %q", scopeName, selector, prop, got, want)
	}
}

func lookupDecl(rules map[string]map[string]string, prop string, selectors ...string) string {
	var val string
	for _, sel := range selectors {
		if v, ok := rules[sel][prop]; ok {
			val = v
		}
	}
	return val
}

func assertGridMinMax01fr(t *testing.T, blocks map[string]map[string]map[string]string, scope, selector string) {
	t.Helper()
	val := blocks[scope][selector]["grid-template-columns"]
	if !cssMinMax01frRe.MatchString(val) {
		t.Errorf("%s %q grid-template-columns: got %q, want minmax(0, 1fr)", scope, selector, val)
		return
	}
	withoutMinMax := cssMinMax01frRe.ReplaceAllString(val, "")
	if cssBare1frRe.MatchString(withoutMinMax) {
		t.Errorf("%s %q grid-template-columns contains bare 1fr: %q", scope, selector, val)
	}
}

func TestStylesMobileWrappingAndFilters(t *testing.T) {
	css := fetchAsset(t, "/assets/styles.css")
	stripped := stripCSSComments(css)
	if match := cssImportRe.FindString(stripped); match != "" {
		t.Errorf("styles.css must not use @import, found %q", match)
	}
	if match := cssExternalURL.FindString(stripped); match != "" {
		t.Errorf("styles.css must not reference external URLs, found %q", match)
	}

	blocks := parseCSSBlocks(css)
	top := blocks[""]

	wrapSelectors := []string{
		".evidence-chip",
		".snapshot-list",
		".timeline-item",
		".timeline-payload",
		".timeline-content",
		".timeline-state",
		".timeline-meta",
		".timeline-actor",
		".evidence-ids",
		".detail-summary",
		".endpoint-row code",
		".resource-role",
		".resource-tag",
	}
	for _, sel := range wrapSelectors {
		assertDecl(t, blocks, "", sel, "max-width", "100%")
		assertDecl(t, blocks, "", sel, "overflow-wrap", "anywhere")
		assertDecl(t, blocks, "", sel, "word-break", "break-word")
	}

	for scope, rules := range blocks {
		for _, prop := range []string{"overflow", "overflow-x", "overflow-y"} {
			if val := rules[".timeline-item"][prop]; strings.Contains(val, "hidden") {
				scopeName := scope
				if scopeName == "" {
					scopeName = "top-level"
				}
				t.Errorf("%s \".timeline-item\" must not set %s: %q (clips .timeline-marker)", scopeName, prop, val)
			}
		}
	}

	if got := lookupDecl(top, "min-width", ".filters select", ".incident-list-panel .filters select"); got != "0" {
		t.Errorf("top-level \".incident-list-panel .filters select\" effective min-width: got %q, want \"0\"", got)
	}
	if got := lookupDecl(top, "max-width", ".filters select", ".incident-list-panel .filters select"); got != "100%" {
		t.Errorf("top-level \".incident-list-panel .filters select\" effective max-width: got %q, want \"100%%\"", got)
	}

	const mq700 = "@media (max-width: 700px)"
	for _, sel := range []string{".incident-layout", ".resource-grid", ".runtime-grid", ".endpoint-list"} {
		assertGridMinMax01fr(t, blocks, mq700, sel)
	}
	assertDecl(t, blocks, mq700, ".incident-list-panel .filters select", "min-width", "0")
	assertDecl(t, blocks, mq700, ".incident-list-panel .filters select", "max-width", "100%")
	assertDecl(t, blocks, mq700, ".table-panel .panel-heading", "flex-wrap", "wrap")
	assertDecl(t, blocks, mq700, ".table-panel .select-label select", "min-width", "0")
	assertDecl(t, blocks, mq700, ".table-panel .select-label select", "max-width", "100%")
	assertDecl(t, blocks, mq700, ".probe-result", "grid-template-columns", "auto minmax(0, 1fr)")
	assertGridMinMax01fr(t, blocks, mq700, ".probe-result")
	assertDecl(t, blocks, "", ".probe-result .probe-health", "white-space", "nowrap")

	const mq420 = "@media (max-width: 420px)"
	assertGridMinMax01fr(t, blocks, mq420, ".detail-facts")
	assertDecl(t, blocks, mq420, ".incident-list-panel .filters select", "min-width", "0")
	assertDecl(t, blocks, mq420, ".incident-list-panel .filters select", "max-width", "100%")
}

func stripJSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	var quote byte
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if quote != 0 {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < len(src) {
				i++
				b.WriteByte(src[i])
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i += end + 3
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func findMatchingJSBrace(src string, openIdx int) int {
	// Stack entries: 0 = regular brace block, >0 = brace depth inside a template ${...} expression.
	var templateExprStack []int
	braceDepth := 1
	var quote byte
	for i := openIdx + 1; i < len(src); i++ {
		ch := src[i]
		if quote == '\'' || quote == '"' {
			if ch == '\\' && i+1 < len(src) {
				i++
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if quote == '`' {
			if ch == '\\' && i+1 < len(src) {
				i++
			} else if ch == '`' {
				quote = 0
			} else if ch == '$' && i+1 < len(src) && src[i+1] == '{' {
				templateExprStack = append(templateExprStack, braceDepth)
				braceDepth++
				quote = 0
				i++
			}
			continue
		}
		switch ch {
		case '\'', '"', '`':
			quote = ch
		case '{':
			braceDepth++
		case '}':
			braceDepth--
			if len(templateExprStack) > 0 && braceDepth == templateExprStack[len(templateExprStack)-1] {
				templateExprStack = templateExprStack[:len(templateExprStack)-1]
				quote = '`'
				continue
			}
			if braceDepth == 0 {
				return i
			}
		}
	}
	return -1
}

func extractJSFunctionBody(src, name string) (string, bool) {
	re := regexp.MustCompile(`\bfunction\s+` + regexp.QuoteMeta(name) + `\s*\(`)
	loc := re.FindStringIndex(src)
	if loc == nil {
		return "", false
	}
	paren := 1
	pos := loc[1]
	for pos < len(src) && paren > 0 {
		switch src[pos] {
		case '(':
			paren++
		case ')':
			paren--
		}
		pos++
	}
	for pos < len(src) && strings.ContainsRune(" \t\n\r", rune(src[pos])) {
		pos++
	}
	if pos >= len(src) || src[pos] != '{' {
		return "", false
	}
	closeIdx := findMatchingJSBrace(src, pos)
	if closeIdx < 0 {
		return "", false
	}
	return src[pos+1 : closeIdx], true
}

func verifyDecodeURIComponentInTryCatch(src string) error {
	type byteRange struct{ start, end int }
	tryRe := regexp.MustCompile(`\btry\s*\{`)
	catchRe := regexp.MustCompile(`^\s*catch\b`)
	var validTryRanges []byteRange
	for _, loc := range tryRe.FindAllStringIndex(src, -1) {
		openIdx := loc[1] - 1
		closeIdx := findMatchingJSBrace(src, openIdx)
		if closeIdx < 0 {
			continue
		}
		if catchRe.MatchString(src[closeIdx+1:]) {
			validTryRanges = append(validTryRanges, byteRange{start: openIdx, end: closeIdx})
		}
	}
	callRe := regexp.MustCompile(`\bdecodeURIComponent\s*\(`)
	calls := callRe.FindAllStringIndex(src, -1)
	if len(calls) == 0 {
		return fmt.Errorf("expected app.js to call decodeURIComponent inside try { ... } catch")
	}
	for _, call := range calls {
		wrapped := false
		for _, r := range validTryRanges {
			if call[0] > r.start && call[0] < r.end {
				wrapped = true
				break
			}
		}
		if !wrapped {
			return fmt.Errorf("decodeURIComponent call at byte %d is not wrapped in try { ... } catch", call[0])
		}
	}
	return nil
}

func TestAppJSSafetyAndKillSwitchStatic(t *testing.T) {
	js := fetchAsset(t, "/assets/app.js")
	stripped := stripJSComments(js)

	forbidden := []struct {
		label string
		re    *regexp.Regexp
	}{
		{"eval(", regexp.MustCompile(`\beval\s*\(`)},
		{"new Function", regexp.MustCompile(`\bnew\s+Function\b`)},
		{"dangerouslySetInnerHTML", regexp.MustCompile(`\bdangerouslySetInnerHTML\b`)},
		{"createContextualFragment", regexp.MustCompile(`\bcreateContextualFragment\b`)},
		{"document.execCommand", regexp.MustCompile(`\bdocument\s*\.\s*execCommand\b`)},
		{"location.href =", regexp.MustCompile(`\blocation\s*\.\s*href\s*=([^=]|$)`)},
		{"@import", regexp.MustCompile(`(?i)@import\b`)},
	}
	for _, pat := range forbidden {
		if match := pat.re.FindString(stripped); match != "" {
			t.Errorf("app.js contains forbidden pattern %s: %q", pat.label, match)
		}
	}

	required := []string{
		"textContent",
		"Object.hasOwn",
		"isKillActive",
		"ownKill",
		"planeKillActive",
		"hostKillScope",
		"targetKillActive",
	}
	for _, token := range required {
		if !strings.Contains(stripped, token) {
			t.Errorf("app.js missing expected identifier %q", token)
		}
	}

	if err := verifyDecodeURIComponentInTryCatch(stripped); err != nil {
		t.Error(err)
	}

	body, ok := extractJSFunctionBody(stripped, "updateTicket")
	if !ok {
		t.Fatal("could not locate function updateTicket() in app.js")
	}
	legacy := []struct {
		label string
		re    *regexp.Regexp
	}{
		{"kill.planes[card.plane]", regexp.MustCompile(`\bkill\s*\.\s*planes\s*\[\s*card\s*\.\s*plane\s*\]`)},
		{"kill.targets[card.target_ref]", regexp.MustCompile(`\bkill\s*\.\s*targets\s*\[\s*card\s*\.\s*target_ref\s*\]`)},
		{"kill.fleet === 'fleet'", regexp.MustCompile(`\bkill\s*\.\s*fleet\s*===?\s*['"]fleet['"]`)},
	}
	for _, pat := range legacy {
		if match := pat.re.FindString(body); match != "" {
			t.Errorf("updateTicket() still uses legacy check %s: %q", pat.label, match)
		}
	}
}

func TestAppJSKillSwitchMatching(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH")
	}
	appJS := fetchAsset(t, "/assets/app.js")
	payload, err := json.Marshal(struct {
		Source string `json:"source"`
		Checks string `json:"checks"`
	}{Source: appJS, Checks: killSwitchChecks})
	if err != nil {
		t.Fatalf("marshal app.js payload: %v", err)
	}

	const harness = `
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const { source, checks } = JSON.parse(fs.readFileSync(0, 'utf8'));

function makeClassList() {
  const set = new Set();
  return {
    add(...names) { names.forEach((n) => { if (n) set.add(n); }); },
    remove(...names) { names.forEach((n) => set.delete(n)); },
    toggle(name, force) {
      const next = force === undefined ? !set.has(name) : Boolean(force);
      if (next) set.add(name);
      else set.delete(name);
      return next;
    },
    contains(name) { return set.has(name); },
    replaceAll(value) {
      set.clear();
      String(value || '').split(/\s+/).filter(Boolean).forEach((n) => set.add(n));
    },
    toString() { return [...set].join(' '); },
  };
}

function makeEl(tag = 'div', id = '') {
  const classList = makeClassList();
  const attrs = new Map();
  const el = {
    tagName: String(tag).toUpperCase(),
    id,
    classList,
    dataset: {},
    children: [],
    options: [],
    disabled: false,
    inert: false,
    value: '',
    title: '',
    type: '',
    scope: '',
    _text: '',
    get className() { return classList.toString(); },
    set className(v) { classList.replaceAll(v); },
    get childElementCount() { return this.children.length; },
    get textContent() {
      if (this.children.length === 0) return this._text;
      return this._text + this.children.map((c) => c.textContent ?? '').join('');
    },
    set textContent(v) {
      this._text = v === undefined || v === null ? '' : String(v);
      this.children = [];
    },
    append(...nodes) {
      for (const n of nodes) {
        this.children.push(typeof n === 'string' ? { textContent: n, children: [] } : n);
      }
    },
    replaceChildren(...nodes) {
      this.children = [];
      this._text = '';
      this.append(...nodes);
    },
    add(opt) { this.options.push(opt); },
    addEventListener() {},
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    focus() {},
    matches() { return false; },
  };
  return el;
}

function makeStorage() {
  const store = new Map();
  return {
    getItem(k) { return store.has(k) ? store.get(k) : null; },
    setItem(k, v) { store.set(k, String(v)); },
    removeItem(k) { store.delete(k); },
    clear() { store.clear(); },
  };
}

const byId = new Map();
const getEl = (id) => {
  if (!byId.has(id)) byId.set(id, makeEl('div', id));
  return byId.get(id);
};

const document = {
  documentElement: makeEl('html'),
  getElementById: getEl,
  createElement: (tag) => makeEl(tag),
  querySelectorAll: () => [],
  querySelector: () => null,
};
const location = { hash: '#incidents', search: '', pathname: '/', origin: 'http://127.0.0.1' };
const history = { replaceState() {} };
const sessionStorage = makeStorage();
const localStorage = makeStorage();
const fetch = () => new Promise(() => {});
class Option {
  constructor(text = '', value = '') {
    this.text = String(text);
    this.value = String(value);
    this.textContent = String(text);
  }
}
const window = {
  document,
  location,
  history,
  sessionStorage,
  localStorage,
  fetch,
  Headers,
  Option,
  URLSearchParams,
  addEventListener() {},
  clearInterval() {},
  setInterval() { return 1; },
  clearTimeout() {},
  setTimeout() { return 1; },
  confirm() { return false; },
};

const ctx = vm.createContext({
  window,
  document,
  location,
  history,
  sessionStorage,
  localStorage,
  fetch,
  Headers,
  Option,
  URLSearchParams,
  clearInterval: window.clearInterval,
  setInterval: window.setInterval,
  clearTimeout: window.clearTimeout,
  setTimeout: window.setTimeout,
  confirm: window.confirm,
  __assert: assert,
  __getEl: getEl,
});

vm.runInContext(source, ctx, { filename: 'app.js' });
vm.runInContext(checks, ctx, { filename: 'kill_switch_checks.js' });
`

	cmd := exec.Command(nodePath, "-e", harness)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node kill-switch harness failed: %v\n%s", err, out)
	}
}

const killSwitchChecks = `
(() => {
  const assert = __assert;
  assert.equal(typeof isKillActive, 'function', 'isKillActive must be a function');
  assert.equal(typeof ownKill, 'function', 'ownKill must be a function');
  assert.equal(typeof planeKillActive, 'function', 'planeKillActive must be a function');
  assert.equal(typeof hostKillScope, 'function', 'hostKillScope must be a function');
  assert.equal(typeof targetKillActive, 'function', 'targetKillActive must be a function');
  assert.equal(typeof updateTicket, 'function', 'updateTicket must be a function');
  assert.equal(typeof renderGuardrails, 'function', 'renderGuardrails must be a function');
  assert.equal(typeof updateKillWarning, 'function', 'updateKillWarning must be a function');

  // a. isKillActive
  for (const clearVal of ['', 'clear', null, undefined]) {
    assert.equal(isKillActive(clearVal), false, 'expected inactive for ' + String(clearVal));
  }
  for (const activeVal of ['fleet', 'plane', 'target', 'other']) {
    assert.equal(isKillActive(activeVal), true, 'expected active for ' + activeVal);
  }

  // ownKill ignores inherited prototype keys
  assert.equal(isKillActive(ownKill({}, 'constructor')), false);
  assert.equal(isKillActive(ownKill({}, 'toString')), false);
  assert.equal(isKillActive(ownKill({}, '__proto__')), false);
  assert.equal(isKillActive(ownKill(null, 'node-a')), false);
  assert.equal(isKillActive(ownKill(undefined, 'node-a')), false);
  assert.equal(ownKill({ 'node-a': 'target' }, 'node-a'), 'target');

  // a2. planeKillActive (case-insensitive, trimmed, prototype-safe)
  assert.equal(planeKillActive({ planes: { host: 'plane' } }, 'host'), true);
  assert.equal(planeKillActive({ planes: { HOST: 'plane' } }, 'host'), true);
  assert.equal(planeKillActive({ planes: { ' HOST ': 'fleet' } }, ' host '), true);
  assert.equal(planeKillActive({ planes: { HOST: 'clear' } }, 'host'), false);
  assert.equal(planeKillActive({ planes: { k8s: 'plane' } }, 'host'), false);
  assert.equal(planeKillActive({ planes: {} }, 'constructor'), false);
  assert.equal(planeKillActive({ planes: {} }, 'toString'), false);
  assert.equal(planeKillActive({ planes: {} }, '__proto__'), false);
  assert.equal(planeKillActive({ planes: { '': 'plane' } }, ''), false);
  assert.equal(planeKillActive(null, 'host'), false);

  // b. hostKillScope
  assert.equal(hostKillScope('host:systemd/node-a/app.service'), 'node-a');
  assert.equal(hostKillScope('host:systemd/node%2Da/app.service'), 'node-a');
  assert.equal(hostKillScope('host:systemd/node%2B1/app.service'), 'node+1');
  assert.equal(hostKillScope('host:systemd/%20node-a/app.service'), 'node-a');
  assert.equal(hostKillScope('host:systemd/edge-role@node-a/app.service'), 'node-a');
  assert.equal(hostKillScope('host:systemd/edge%40role/app.service'), 'edge@role');
  assert.equal(hostKillScope('host:node-a'), 'node-a');
  assert.equal(hostKillScope('HOST:Node-A'), 'Node-A');
  assert.equal(hostKillScope('host:host/node-a'), 'node-a');
  assert.equal(hostKillScope('host:host/edge-role/node-a'), 'node-a');
  assert.equal(hostKillScope('host:systemd/node%2Fa/app.service'), '');
  assert.equal(hostKillScope('host:systemd/%E0%A4%A/app.service'), '');
  assert.equal(hostKillScope('host:systemd/%20/app.service'), '');
  assert.equal(hostKillScope('host:systemd//app.service'), '');
  assert.equal(hostKillScope('host:systemd/node-a/app/extra'), '');
  assert.equal(hostKillScope('k8s:pod/cluster/ns/pod'), '');
  assert.equal(hostKillScope(''), '');
  assert.equal(hostKillScope(null), '');
  assert.equal(hostKillScope(undefined), '');

  // c. targetKillActive
  state.overview = null;
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a/app.service': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    true
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    true
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'host:systemd/node%2Da/app.service', 'host'),
    true
  );
  assert.equal(
    targetKillActive(
      { targets: { 'host:systemd/node-a/app.service': 'clear', 'node-a': 'target' } },
      'host:systemd/node-a/app.service',
      'host'
    ),
    true
  );
  assert.equal(
    targetKillActive({ targets: { 'node/a': 'target', node: 'target' } }, 'host:systemd/node%2Fa/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/%E0%A4%A/app.service': 'target' } }, 'host:systemd/%E0%A4%A/app.service', 'host'),
    true
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'host:systemd/%E0%A4%A/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'k8s:pod/node-a/ns/pod', 'k8s'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'k8s:pod/node-a/ns/pod', 'host'),
    false
  );
  assert.equal(targetKillActive({ targets: {} }, 'constructor', 'host'), false);
  assert.equal(targetKillActive({ targets: {} }, 'toString', 'host'), false);
  assert.equal(targetKillActive({ targets: {} }, '__proto__', 'host'), false);
  assert.equal(targetKillActive({ targets: {} }, 'host:systemd/constructor/app.service', 'host'), false);
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, '__proto__', 'host'), false);
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, 'constructor', 'host'), false);
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, 'toString', 'host'), false);
  assert.equal(targetKillActive(null, 'host:systemd/node-a/app.service', 'host'), false);
  assert.equal(targetKillActive(undefined, 'host:systemd/node-a/app.service', 'host'), false);
  assert.equal(targetKillActive({}, 'host:systemd/node-a/app.service', 'host'), false);
  assert.equal(targetKillActive({ targets: null }, 'host:systemd/node-a/app.service', 'host'), false);
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'fleet' } }, 'host:systemd/node-a/app.service', 'host'),
    true
  );

  // c2. Host aliases & case-insensitive matching
  for (const key of ['host:node-a', 'HOST:Node-A', 'host:host/node-a', 'host:host/edge-role/node-a', 'Node-A', ' node-a ']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'node-a', 'host'),
      true,
      'bare target node-a should match kill key ' + JSON.stringify(key)
    );
  }
  for (const key of ['host:node-a', 'HOST:Node-A', 'host:host/node-a', 'host:host/edge-role/node-a', 'Node-A']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'node-a', 'k8s'),
      false,
      'bare target node-a on k8s plane must not match host kill key ' + JSON.stringify(key)
    );
  }
  assert.equal(
    targetKillActive({ targets: { ' node-a ': 'target' } }, 'node-a', 'k8s'),
    true,
    'trimmed exact target key still matches on non-host plane'
  );
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, 'host:node-a', 'host'), true);
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, 'host:node-a'), true);
  assert.equal(targetKillActive({ targets: { 'node-a': 'target' } }, 'host:host/edge-role/node-a', 'host'), true);
  assert.equal(targetKillActive({ targets: { 'host:node-a': 'target' } }, 'host:host/edge-role/node-a', 'host'), true);
  assert.equal(targetKillActive({ targets: { 'edge-role': 'target' } }, 'host:host/edge-role/node-a', 'host'), false);

  // c3. role@host syntax and %40 preservation
  for (const key of ['node-a', 'host:node-a', 'host:host/edge-role/node-a', 'host:systemd/node-a/app.service', 'HOST:systemd/Node-A/app.service']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'host:systemd/edge-role@node-a/app.service', 'host'),
      true,
      'role@host target should match kill key ' + JSON.stringify(key)
    );
  }
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'host:systemd/team%40ops@node-a/app.service', 'host'),
    true
  );
  assert.equal(
    targetKillActive({ targets: { ops: 'target' } }, 'host:systemd/team%40ops/app.service', 'host'),
    false,
    '%40 in role must not be split as role@host'
  );
  assert.equal(
    targetKillActive({ targets: { 'team@ops': 'target' } }, 'host:systemd/team%40ops/app.service', 'host'),
    true
  );

  // c4. Unique role -> host resolution vs shared role
  state.overview = {
    hosts: [
      { name: 'Node-A', role: 'edge-role' },
      { name: 'node-b', role: 'shared-role' },
      { name: 'node-c', role: 'shared-role' },
      { name: 'node-d', role: 'team@ops' },
      { name: 'node-e', role: 'constructor' },
    ],
  };
  for (const key of ['node-a', 'host:node-a', 'HOST:Node-A', 'host:host/edge-role/node-a', 'host:systemd/node-a/app.service']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'host:systemd/edge-role/app.service', 'host'),
      true,
      'unique role target should match ' + JSON.stringify(key)
    );
  }
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/edge-role/app.service': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    true,
    'resource kill key with unique role should match same resource addressed by host name'
  );
  assert.equal(
    targetKillActive({ targets: { 'node-d': 'target' } }, 'host:systemd/team%40ops/app.service', 'host'),
    true,
    'unique role containing %40 should resolve to host name'
  );
  assert.equal(
    targetKillActive({ targets: { 'node-a': 'target' } }, 'host:systemd/edge-role', 'host'),
    true,
    '2-segment resource target with unique role should match host kill key'
  );
  for (const key of ['node-b', 'host:node-b', 'node-c', 'host:node-c', 'host:systemd/node-b/app.service']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'host:systemd/shared-role/app.service', 'host'),
      false,
      'shared role across 2 hosts must NOT match ' + JSON.stringify(key)
    );
  }
  assert.equal(
    targetKillActive({ targets: { 'shared-role': 'target' } }, 'host:systemd/shared-role/app.service', 'host'),
    true,
    'shared role still matches exact role scope kill key'
  );
  assert.equal(
    targetKillActive({ targets: { 'node-e': 'target' } }, 'host:systemd/constructor/app.service', 'host'),
    true,
    'Map-based role lookup safely handles prototype-named roles'
  );

  // c5. %20-padded scope trimming
  for (const key of ['node-a', 'host:node-a', 'host:systemd/node-a/app.service']) {
    assert.equal(
      targetKillActive({ targets: { [key]: 'target' } }, 'host:systemd/%20node-a/app.service', 'host'),
      true,
      '%20-padded scope should trim and match ' + JSON.stringify(key)
    );
  }
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/%20Node-A/app.service': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    true
  );

  // c6. Resource-level kill keys must NOT widen to sibling resources or bare host
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a/other.service': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a/other.service': 'target' } }, 'node-a', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a/other.service': 'target' } }, 'host:node-a', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a/other.service': 'target' } }, 'host:systemd/edge-role/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:docker/node-a/app.service': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a': 'target' } }, 'host:systemd/node-a/app.service', 'host'),
    false
  );
  assert.equal(
    targetKillActive({ targets: { 'host:systemd/node-a': 'target' } }, 'node-a', 'host'),
    false
  );

  // d. updateTicket()
  function resetTicketDOM(targetRef, killSwitch, plane = 'host', hosts = []) {
    const countdown = __getEl('ticket-countdown');
    countdown.dataset.expires = String(Date.now() + 60000);
    const approve = __getEl('approve-plan');
    approve.disabled = false;
    const reject = __getEl('reject-plan');
    reject.disabled = false;
    const note = __getEl('ticket-note');
    note.textContent = '';
    note.className = 'error-text hidden';
    state.pendingIncidents.clear();
    state.overview = { hosts };
    state.card = {
      incident_id: 'inc-1',
      plane,
      target_ref: targetRef,
      approval: { ticket_id: 'tkt-1', decision: '' },
    };
    state.guardrails = {
      remediation_enabled: true,
      kill_switch: killSwitch,
    };
  }

  const uniqueHosts = [
    { name: 'node-a', role: 'edge-role' },
    { name: 'node-b', role: 'shared-role' },
    { name: 'node-c', role: 'shared-role' },
  ];

  for (const tc of [
    {
      name: 'host scope frozen',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'node-a': 'target' } },
    },
    {
      name: 'percent-encoded host scope frozen',
      ref: 'host:systemd/node%2Da/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'node-a': 'target' } },
    },
    {
      name: '%20-padded host scope frozen',
      ref: 'host:systemd/%20node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:node-a': 'target' } },
    },
    {
      name: 'bare host ref matched by host:host/edge-role/node-a',
      ref: 'node-a',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:host/edge-role/node-a': 'target' } },
    },
    {
      name: 'bare host ref matched by HOST:Node-A',
      ref: 'node-a',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'HOST:Node-A': 'target' } },
    },
    {
      name: 'role@host ref matched by host:host/edge-role/node-a',
      ref: 'host:systemd/edge-role@node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:host/edge-role/node-a': 'target' } },
    },
    {
      name: 'unique role ref matched by host:node-a',
      ref: 'host:systemd/edge-role/app.service',
      hosts: uniqueHosts,
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:node-a': 'target' } },
    },
    {
      name: 'fleet has target state',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'target', planes: { host: 'clear' }, targets: {} },
    },
    {
      name: 'plane has fleet state',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'fleet' }, targets: {} },
    },
    {
      name: 'uppercase plane freeze disables Approve',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { HOST: 'plane' }, targets: {} },
    },
  ]) {
    resetTicketDOM(tc.ref, tc.kill, tc.plane || 'host', tc.hosts || []);
    updateTicket();
    assert.equal(__getEl('approve-plan').disabled, true, tc.name + ': approve should be disabled');
    assert.match(__getEl('ticket-note').textContent, /Kill-Switch/i, tc.name + ': note should mention Kill-Switch');
    assert.equal(__getEl('ticket-note').classList.contains('hidden'), false, tc.name + ': note should be visible');
    assert.equal(__getEl('reject-plan').disabled, false, tc.name + ': reject should remain enabled');
  }

  for (const tc of [
    {
      name: 'other host scope frozen',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'node-b': 'target' } },
    },
    {
      name: 'sibling resource frozen does not block app.service',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:systemd/node-a/other.service': 'target' } },
    },
    {
      name: 'sibling resource frozen does not block bare host node-a',
      ref: 'node-a',
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:systemd/node-a/other.service': 'target' } },
    },
    {
      name: 'shared role across 2 hosts does not spuriously block on node-b freeze',
      ref: 'host:systemd/shared-role/app.service',
      hosts: uniqueHosts,
      kill: { active: true, fleet: 'clear', planes: { host: 'clear' }, targets: { 'node-b': 'target' } },
    },
    {
      name: 'explicit clear states',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: false, fleet: 'clear', planes: { host: 'clear' }, targets: { 'host:systemd/node-a/app.service': 'clear' } },
    },
    {
      name: 'empty string states',
      ref: 'host:systemd/node-a/app.service',
      kill: { active: false, fleet: '', planes: { host: '' }, targets: { 'node-a': '' } },
    },
  ]) {
    resetTicketDOM(tc.ref, tc.kill, tc.plane || 'host', tc.hosts || []);
    updateTicket();
    assert.equal(__getEl('approve-plan').disabled, false, tc.name + ': approve should stay enabled');
    assert.equal(__getEl('ticket-note').textContent, '', tc.name + ': note should be empty');
    assert.equal(__getEl('ticket-note').classList.contains('hidden'), true, tc.name + ': note should be hidden');
  }

  // e. renderGuardrails() and updateKillWarning()
  state.guardrails = {};
  state.overview = { kill_switch_active: false };
  updateKillWarning();
  assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), true);

  state.guardrails = { kill_switch: null };
  state.overview = { kill_switch_active: true };
  updateKillWarning();
  assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), false);

  state.guardrails = { kill_switch: { active: false } };
  state.overview = { kill_switch_active: true };
  updateKillWarning();
  assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), true);

  function readScopes() {
    const out = {};
    for (const row of __getEl('kill-scopes').children) {
      out[row.children[0].textContent] = row.children[1].textContent;
    }
    return out;
  }

  assert.equal(ownKill('abc', '0'), '');

  state.overview = { kill_switch_active: true };
  for (const data of [{}, { kill_switch: null }]) {
    renderGuardrails(data);
    assert.equal(state.guardrails, null);
    assert.equal(__getEl('fleet-switch').disabled, true);
    assert.equal(__getEl('guardrail-status').textContent, 'Status unavailable');
    assert.match(__getEl('guardrail-status').className, /badge-amber/);
    assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), false);
  }

  state.overview = { kill_switch_active: false };
  for (const data of [
    { kill_switch: { active: false, fleet: '', planes: null, targets: undefined } },
    { remediation_enabled: true, kill_switch: { active: false, fleet: '', planes: { host: '' }, targets: { 'node-a': '', 'node-b': 'clear' } } },
  ]) {
    renderGuardrails(data);
    assert.equal(__getEl('guardrail-status').textContent, 'Kill-Switch clear');
    assert.match(__getEl('guardrail-status').className, /badge-green/);
    assert.equal(__getEl('fleet-switch').textContent, 'Freeze Fleet');
    assert.equal(__getEl('fleet-switch').disabled, false);
    assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), true);
    assert.deepEqual(readScopes(), {
      Fleet: 'Clear',
      'Frozen planes': 'Clear',
      'Frozen targets': 'Clear',
    });
  }

  renderGuardrails({
    remediation_enabled: true,
    kill_switch: {
      active: false,
      fleet: 'target',
      planes: { host: 'fleet', k8s: '' },
      targets: { 'node-a': 'plane', 'node-b': 'clear', 'node-c': '' },
    },
  });
  assert.equal(__getEl('fleet-switch').textContent, 'Clear Freeze');
  assert.deepEqual(readScopes(), {
    Fleet: 'Frozen',
    'Frozen planes': 'host',
    'Frozen targets': 'node-a',
  });

  renderGuardrails({
    remediation_enabled: true,
    kill_switch: {
      active: true,
      fleet: 'target',
      planes: { host: 'fleet' },
      targets: { 'node-a': 'plane', 'node-b': 'clear', 'node-c': '' },
    },
  });
  assert.equal(__getEl('guardrail-status').textContent, 'Kill-Switch active');
  assert.match(__getEl('guardrail-status').className, /badge-red/);
  assert.equal(__getEl('kill-switch-badge').classList.contains('hidden'), false);
  assert.equal(__getEl('fleet-switch').textContent, 'Clear Freeze');
  assert.deepEqual(readScopes(), {
    Fleet: 'Frozen',
    'Frozen planes': 'host',
    'Frozen targets': 'node-a',
  });
})();
`
