// Package web implements the read-only mail viewing UI.
package web

import (
	"bytes"
	"context"
	"crypto/cipher"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/emersion/go-message"
	// Registers charset decoders (GB2312/GBK/Big5/...) into go-message's
	// global registry, so message.Read converts bodies to UTF-8 itself.
	_ "github.com/emersion/go-message/charset"
	"github.com/yankeguo/airmx/internal/maildir"
	"github.com/yankeguo/airmx/internal/push"
)

//go:embed templates
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

type Server struct {
	store        *maildir.Store
	username     string
	passwordHash []byte
	push         *push.Service // nil disables Web Push
	swJS         []byte
	tpl          *template.Template
	mux          http.Handler

	gcmOnce sync.Once
	gcm     cipher.AEAD

	srvMu   sync.Mutex
	httpSrv *http.Server
}

func New(store *maildir.Store, username, passwordBcrypt string, pushSvc *push.Service, assetVersion string) *Server {
	// Without an injected build revision, fall back to the process start
	// time so cache busting still works on restart.
	if assetVersion == "" {
		assetVersion = strconv.FormatInt(time.Now().Unix(), 36)
	}
	s := &Server{
		store:        store,
		username:     username,
		passwordHash: []byte(passwordBcrypt),
		push:         pushSvc,
		swJS:         must(staticFS.ReadFile("static/sw.js")),
		tpl: template.Must(template.New("").Funcs(template.FuncMap{
			"fdate":    formatListDate,
			"add":      func(a, b int) int { return a + b },
			"sub":      func(a, b int) int { return a - b },
			"asset":    func(p string) string { return assetURL(assetVersion, p) },
			"urlesc":   url.PathEscape,
			"initial":  avatarInitial,
			"hue":      avatarHue,
			"fileicon": fileIcon,
		}).ParseFS(templatesFS, "templates/*.html")),
	}
	mux := http.NewServeMux()
	// Public routes. Static assets must be reachable from the login page,
	// so they live outside the auth middleware; the service worker must sit
	// at the root to control the whole origin.
	mux.Handle("GET /static/", withCache(http.FileServerFS(staticFS)))
	mux.HandleFunc("GET /sw.js", s.handleServiceWorker)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /lang", s.handleLang)
	// Protected routes.
	mux.Handle("GET /{$}", s.requireAuth(http.HandlerFunc(s.handleList)))
	mux.Handle("GET /mail/{id}", s.requireAuth(http.HandlerFunc(s.handleView)))
	mux.Handle("GET /mail/{id}/html", s.requireAuth(http.HandlerFunc(s.handleHTML)))
	mux.Handle("GET /mail/{id}/attach/{n}", s.requireAuth(http.HandlerFunc(s.handleAttach)))
	mux.Handle("POST /mail/{id}/delete", s.requireAuth(http.HandlerFunc(s.handleDelete)))
	mux.Handle("POST /api/push/subscribe", s.requireAuth(http.HandlerFunc(s.handlePushSubscribe)))
	mux.Handle("POST /api/push/unsubscribe", s.requireAuth(http.HandlerFunc(s.handlePushUnsubscribe)))

	csrf := http.NewCrossOriginProtection()
	s.mux = withSecurityHeaders(csrf.Handler(mux))
	return s
}

// ListenAndServe serves the UI with explicit HTTP timeouts. All pages except
// /login require a valid session cookie; see auth.go.
func (s *Server) ListenAndServe(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.srvMu.Lock()
	s.httpSrv = srv
	s.srvMu.Unlock()
	log.Printf("web: listening on %s", addr)
	return srv.ListenAndServe()
}

// Shutdown gracefully drains active HTTP connections until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	s.srvMu.Lock()
	srv := s.httpSrv
	s.srvMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// uiCSP is the baseline Content-Security-Policy for AirMX's own pages.
// All scripts are external first-party files ('self'), eliminating inline
// script execution; inline style attributes are permitted for per-sender
// avatar hues (--hue) while stylesheets/fonts load from self and jsDelivr.
const uiCSP = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +
	"font-src 'self' https://cdn.jsdelivr.net; " +
	"img-src 'self' data:; " +
	"object-src 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'self'"

// withSecurityHeaders sets baseline hardening headers on every response.
// The HTML-body and attachment endpoints override Content-Security-Policy
// themselves, and SAMEORIGIN framing must stay allowed for the HTML-body
// endpoint (the view page embeds it in a sandboxed iframe).
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Content-Security-Policy", uiCSP)
		next.ServeHTTP(w, r)
	})
}

// withCache sets a long cache lifetime on embedded static assets: their
// URLs carry a build-revision query (?v=, see the asset template func), so
// the content at any given URL never changes.
func withCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=604800")
		next.ServeHTTP(w, r)
	})
}

// assetURL appends the build revision to a static asset path for cache
// busting: /static/style.css -> /static/style.css?v=abc1234.
func assetURL(version, path string) string {
	return path + "?v=" + version
}

type listData struct {
	T         catalog
	PageTitle string
	Messages  []maildir.Message
	Page      int
	Pages     int
	Total     int
	// PushKey is the VAPID public key, empty when Web Push is disabled.
	PushKey string
}

// listPageSize is the number of messages shown per page.
const listPageSize = 50

// handleList renders the unified message listing, paginated with ?p=N.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	msgs, err := s.store.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	total := len(msgs)
	pages := (total + listPageSize - 1) / listPageSize
	if pages == 0 {
		pages = 1
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("p"))
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * listPageSize
	end := min(start+listPageSize, total)
	var pushKey string
	if s.push != nil {
		pushKey = s.push.PublicKey()
	}
	cat := catalogFor(r)
	s.render(w, "list.html", listData{
		T:         cat,
		PageTitle: cat.Inbox + " - AirMX",
		Messages:  msgs[start:end],
		Page:      page,
		Pages:     pages,
		Total:     total,
		PushKey:   pushKey,
	})
}

type attachment struct {
	N        int
	Filename string
	Type     string
	Size     string
}

type viewData struct {
	T         catalog
	PageTitle string
	ID        string
	Subject   string
	From      string
	To        string
	Date      string
	Spam      bool
	TextBody  string
	HasHTML   bool
	Attach    []attachment
}

// formatListDate renders a compact timestamp for the message list: time only
// for mail from today, month-day within the year, full date for older mail.
func formatListDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	now := time.Now()
	y, m, d := t.Local().Date()
	ny, nm, nd := now.Date()
	switch {
	case y == ny && m == nm && d == nd:
		return t.Local().Format("15:04")
	case y == ny:
		return t.Local().Format("01-02")
	default:
		return t.Local().Format("2006-01-02")
	}
}

// walkMessage classifies the entities of a message: plain text body, HTML
// body (both already decoded to UTF-8 by go-message), and attachments (by
// walk order).
func walkMessage(raw []byte) (text, htmlBody string, attach []attachment) {
	// Read may return an error for unknown charsets/encodings while still
	// returning a usable entity; walk whatever we got.
	e, _ := message.Read(bytes.NewReader(raw))
	if e == nil {
		return "", "", nil
	}
	n := 0
	_ = e.Walk(func(_ []int, part *message.Entity, err error) error {
		if err != nil || part == nil {
			return nil
		}
		mt, params, _ := part.Header.ContentType()
		disp, dparams, _ := part.Header.ContentDisposition()
		filename := dparams["filename"]
		if filename == "" {
			filename = params["name"]
		}
		isAttach := disp == "attachment" || filename != ""
		switch {
		case !isAttach && mt == "text/plain" && text == "":
			text = readBody(part)
		case !isAttach && mt == "text/html" && htmlBody == "":
			htmlBody = readBody(part)
		case isAttach:
			if filename == "" {
				filename = fmt.Sprintf("part-%d", n)
			}
			// The decoded size is cheap to compute while walking and much
			// more useful in the UI than the raw MIME size.
			size, _ := io.Copy(io.Discard, part.Body)
			attach = append(attach, attachment{N: n, Filename: filename, Type: mt, Size: humanSize(size)})
			n++
		}
		return nil
	})
	return text, htmlBody, attach
}

// readBody returns the decoded body of an entity. go-message already
// converts transfer encoding and charset to UTF-8 on Read, so no further
// conversion is needed (doing it again would double-decode).
func readBody(e *message.Entity) string {
	b, err := io.ReadAll(e.Body)
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Server) handleView(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw, err := s.store.Open(id)
	if err != nil {
		s.storeError(w, r, "open", id, err)
		return
	}
	h := headerOf(raw)
	text, htmlBody, attach := walkMessage(raw)
	// Messages without a text/plain part get one derived from the HTML, so
	// the default view never needs to load the HTML (and its remote images).
	if text == "" && htmlBody != "" {
		text = htmlToText(htmlBody)
	}
	cat := catalogFor(r)
	subject := maildir.DecodeHeader(h.Get("Subject"))
	titleSubject := subject
	if titleSubject == "" {
		titleSubject = cat.NoSubject
	}
	s.render(w, "view.html", viewData{
		T:         cat,
		PageTitle: titleSubject + " - AirMX",
		ID:        id,
		Subject:   subject,
		From:      maildir.FormatAddress(h.Get("From")),
		To:        maildir.FormatAddressList(h.Get("To")),
		Date:      formatFullDate(h.Get("Date")),
		Spam:      strings.Contains(h.Get("X-Spam-Status"), "action=spam"),
		TextBody:  text,
		HasHTML:   htmlBody != "",
		Attach:    attach,
	})
}

func (s *Server) storeError(w http.ResponseWriter, r *http.Request, op, id string, err error) {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, maildir.ErrInvalidID) {
		http.NotFound(w, r)
		return
	}
	log.Printf("web: %s %s: %v", op, id, err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// formatFullDate renders a message Date header as "2006-01-02 15:04" in
// local time; unparseable values are returned as-is.
func formatFullDate(s string) string {
	t, err := mail.ParseDate(s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04")
}

// humanSize renders a byte count compactly, e.g. "512 B", "1.5 MB".
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// avatarInitial returns the first letter of a display name or address for
// the avatar chip: "Alice <a@b.c>" -> "A", "a@b.c" -> "A".
func avatarInitial(from string) string {
	if a, err := mail.ParseAddress(from); err == nil {
		if a.Name != "" {
			from = a.Name
		} else {
			from = a.Address
		}
	}
	from = strings.TrimSpace(from)
	if from == "" {
		return "?"
	}
	r, _ := utf8.DecodeRuneInString(from)
	return string(unicode.ToUpper(r))
}

// fileIcon picks a Bootstrap Icons class for an attachment MIME type.
func fileIcon(mt string) string {
	mt = strings.ToLower(mt)
	switch {
	case strings.HasPrefix(mt, "image/"):
		return "bi-file-earmark-image"
	case strings.HasPrefix(mt, "video/"):
		return "bi-file-earmark-play"
	case strings.HasPrefix(mt, "audio/"):
		return "bi-file-earmark-music"
	case mt == "application/pdf" || strings.HasSuffix(mt, "/pdf"):
		return "bi-file-earmark-pdf"
	case strings.Contains(mt, "zip") || strings.Contains(mt, "compressed") || strings.Contains(mt, "tar"):
		return "bi-file-earmark-zip"
	case strings.HasPrefix(mt, "text/") || strings.Contains(mt, "json") || strings.Contains(mt, "xml"):
		return "bi-file-earmark-text"
	default:
		return "bi-file-earmark"
	}
}

// avatarHue maps an address to a deterministic hue (0-359) so each sender
// gets a stable avatar color.
func avatarHue(from string) int {
	if a, err := mail.ParseAddress(from); err == nil && a.Address != "" {
		from = a.Address
	}
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(from))))
	return int(h.Sum32() % 360)
}

func headerOf(raw []byte) mail.Header {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return mail.Header{}
	}
	return msg.Header
}

// handleHTML serves the decoded HTML body in isolation; the parent page
// embeds it in a sandboxed iframe.
func (s *Server) handleHTML(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw, err := s.store.Open(id)
	if err != nil {
		s.storeError(w, r, "open", id, err)
		return
	}
	_, htmlBody, _ := walkMessage(raw)
	if htmlBody == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// No scripts, no forms; only images and inline styles may load. base-uri
	// is intentionally not restricted: we inject <base target="_blank"> so
	// links open in a new tab instead of navigating the sandboxed frame
	// (only the first <base> in a document takes effect, so ours wins).
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; img-src data: https:; style-src 'unsafe-inline'; form-action 'none'; object-src 'none'; frame-ancestors 'self'")
	io.WriteString(w, withBaseTargetBlank(htmlBody))
}

// withBaseTargetBlank injects <base target="_blank"> right after the first
// <head ...> tag, or prepends it when no head tag exists.
func withBaseTargetBlank(html string) string {
	const base = `<base target="_blank">`
	if k := findHeadTagEnd(html); k >= 0 {
		return html[:k] + base + html[k:]
	}
	return base + html
}

// findHeadTagEnd returns the byte offset immediately after the closing '>' of
// the first <head ...> start tag, or -1 if none exists. It matches ASCII
// case-insensitively directly against s so UTF-8 byte offsets are never shifted
// by Unicode case folding, and avoids false matches on tags like <header>.
func findHeadTagEnd(s string) int {
	for i := 0; i+5 < len(s); i++ {
		if s[i] != '<' {
			continue
		}
		if (s[i+1] == 'h' || s[i+1] == 'H') &&
			(s[i+2] == 'e' || s[i+2] == 'E') &&
			(s[i+3] == 'a' || s[i+3] == 'A') &&
			(s[i+4] == 'd' || s[i+4] == 'D') {
			next := s[i+5]
			if next == '>' {
				return i + 6
			}
			if next == ' ' || next == '\t' || next == '\r' || next == '\n' || next == '/' {
				if j := strings.IndexByte(s[i+5:], '>'); j >= 0 {
					return i + 5 + j + 1
				}
			}
		}
	}
	return -1
}

func (s *Server) handleAttach(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	want, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || want < 0 {
		http.NotFound(w, r)
		return
	}
	rc, err := s.store.Reader(id)
	if err != nil {
		s.storeError(w, r, "reader", id, err)
		return
	}
	defer rc.Close()

	e, _ := message.Read(rc)
	if e == nil {
		http.NotFound(w, r)
		return
	}
	n := 0
	found := false
	_ = e.Walk(func(_ []int, part *message.Entity, err error) error {
		if found || err != nil || part == nil {
			return nil
		}
		disp, dparams, _ := part.Header.ContentDisposition()
		mt, params, _ := part.Header.ContentType()
		filename := dparams["filename"]
		if filename == "" {
			filename = params["name"]
		}
		if disp != "attachment" && filename == "" {
			return nil
		}
		if n == want {
			found = true
			filename = sanitizeFilename(filename, n)
			if mt == "" {
				mt = "application/octet-stream"
			}
			// Headers must be set inside the walk; body read after.
			// FormatMediaType emits an RFC 2231 encoded filename when the
			// name is not ASCII, unlike %q quoting.
			w.Header().Set("Content-Type", mt)
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
			w.Header().Set("Content-Disposition",
				mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
			io.Copy(w, part.Body)
		}
		n++
		return nil
	})
	if !found {
		http.NotFound(w, r)
	}
}

func sanitizeFilename(name string, index int) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(name)
	if name == "" || name == "." || name == "/" || name == ".." {
		return fmt.Sprintf("part-%d", index)
	}
	return name
}

// handleDelete removes a message and advances directly to the next message in
// list order (or returns to the inbox list when there is no next message).
func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	nextID, err := s.store.DeleteAndNext(id)
	if err != nil {
		s.storeError(w, r, "delete", id, err)
		return
	}
	if nextID != "" {
		http.Redirect(w, r, "/mail/"+url.PathEscape(nextID), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleServiceWorker serves the push service worker from the root scope.
// It is never cached so updates roll out on the next page load.
func (s *Server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "sw.js", time.Time{}, bytes.NewReader(s.swJS))
}

// handlePushSubscribe stores a browser push subscription
// (PushSubscription.toJSON() as the request body).
func (s *Server) handlePushSubscribe(w http.ResponseWriter, r *http.Request) {
	if s.push == nil {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.push.Subscribe(body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePushUnsubscribe removes a subscription by endpoint.
func (s *Server) handlePushUnsubscribe(w http.ResponseWriter, r *http.Request) {
	if s.push == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil || req.Endpoint == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.push.Unsubscribe(req.Endpoint); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := s.tpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("web: render %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}
