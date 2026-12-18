// Package webui serves AegisFleet's embedded, dependency-free operator console.
package webui

import (
	"embed"
	"net/http"
	"strconv"
)

//go:embed assets/index.html assets/styles.css assets/app.js
var assets embed.FS

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"

type asset struct {
	name        string
	contentType string
	cache       string
}

var routes = map[string]asset{
	"/":                  {name: "assets/index.html", contentType: "text/html; charset=utf-8", cache: "no-store"},
	"/assets/styles.css": {name: "assets/styles.css", contentType: "text/css; charset=utf-8", cache: "no-cache"},
	"/assets/app.js":     {name: "assets/app.js", contentType: "application/javascript; charset=utf-8", cache: "no-cache"},
}

// Handler serves only the three embedded static assets. Application API routes
// are mounted by internal/app and intentionally are not handled here.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			h.Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}

		a, ok := routes[r.URL.Path]
		if !ok {
			h.Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}

		body, err := assets.ReadFile(a.name)
		if err != nil { // Embed makes this unreachable unless the asset set is broken.
			h.Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		h.Set("Content-Type", a.contentType)
		h.Set("Cache-Control", a.cache)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	})
}
