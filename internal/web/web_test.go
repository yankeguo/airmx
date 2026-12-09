package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yankeguo/airmx/internal/maildir"
)

func TestAvatarInitial(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"Alice <alice@example.com>", "A"},
		{"alice@example.com", "A"},
		{"张三 <zhang@example.cn>", "张"},
		{"", "?"},
		{"  ", "?"},
	} {
		if got := avatarInitial(tc.in); got != tc.want {
			t.Errorf("avatarInitial(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAvatarHue(t *testing.T) {
	// Same sender (whether bare or with a display name) gets the same hue.
	if avatarHue("Alice <alice@example.com>") != avatarHue("alice@example.com") {
		t.Fatal("hue must depend on the address, not the display name")
	}
	for _, from := range []string{"a@example.com", "b@example.com", "张三 <z@example.cn>"} {
		h := avatarHue(from)
		if h < 0 || h >= 360 {
			t.Fatalf("avatarHue(%q) = %d, out of range", from, h)
		}
	}
}

func TestHumanSize(t *testing.T) {
	for _, tc := range []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1.0 KB"},
		{1536, "1.5 KB"},
		{25 << 20, "25.0 MB"},
	} {
		if got := humanSize(tc.in); got != tc.want {
			t.Errorf("humanSize(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatFullDate(t *testing.T) {
	got := formatFullDate("Tue, 01 Jul 2025 10:00:00 +0000")
	if !strings.Contains(got, "2025-07-01") {
		t.Fatalf("formatFullDate = %q", got)
	}
	// Unparseable values pass through untouched.
	if got := formatFullDate("garbage"); got != "garbage" {
		t.Fatalf("formatFullDate(garbage) = %q", got)
	}
}

// Unauthenticated API requests must get a 401, not a login redirect that a
// fetch caller cannot usefully follow.
func TestRequireAuthAPIReturns401(t *testing.T) {
	s := testServer()
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	r := httptest.NewRequest("POST", "/api/push/subscribe", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("api: got %d, want 401", w.Code)
	}

	r = httptest.NewRequest("GET", "/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("page: got %d, want 303", w.Code)
	}
}

func newAuthedTestServer(t *testing.T) (*Server, *maildir.Store, *http.Cookie) {
	t.Helper()
	store := maildir.New(t.TempDir())
	s := New(store, "admin", "$2a$10$pTTiHW/foxx70h2zysQ27ekEje3MuE39DlVa1cEZmhRX3KH.HE6My", nil, "v1")
	val, err := s.seal(fmt.Sprintf("admin|%d", time.Now().Add(time.Hour).Unix()))
	if err != nil {
		t.Fatal(err)
	}
	return s, store, &http.Cookie{Name: sessionCookieName, Value: val}
}

func TestDeleteAdvancesToNextMessage(t *testing.T) {
	s, store, cookie := newAuthedTestServer(t)
	mkMsg := func(subj, date string) []byte {
		return []byte("From: Alice <a@example.com>\r\nTo: me@example.com\r\nSubject: " + subj + "\r\nDate: " + date + "\r\n\r\nhello\r\n")
	}

	oldest, err := store.Deliver("me@example.com", mkMsg("oldest", "Tue, 01 Jul 2025 10:00:00 +0000"))
	if err != nil {
		t.Fatal(err)
	}
	middle, err := store.Deliver("me@example.com", mkMsg("middle", "Tue, 01 Jul 2025 11:00:00 +0000"))
	if err != nil {
		t.Fatal(err)
	}
	newest, err := store.Deliver("me@example.com", mkMsg("newest", "Tue, 01 Jul 2025 12:00:00 +0000"))
	if err != nil {
		t.Fatal(err)
	}

	postDelete := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mail/"+id+"/delete", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.mux.ServeHTTP(w, r)
		return w
	}

	// Deleting the newest message redirects to the next (middle) message.
	w := postDelete(newest)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mail/"+middle {
		t.Fatalf("delete newest: status=%d location=%q, want 303 /mail/%s", w.Code, w.Header().Get("Location"), middle)
	}

	// Deleting the middle message redirects to the oldest message.
	w = postDelete(middle)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/mail/"+oldest {
		t.Fatalf("delete middle: status=%d location=%q, want 303 /mail/%s", w.Code, w.Header().Get("Location"), oldest)
	}

	// Deleting the last remaining message returns to the list page.
	w = postDelete(oldest)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("delete oldest: status=%d location=%q, want 303 /", w.Code, w.Header().Get("Location"))
	}

	// Deleting a missing message returns 404.
	w = postDelete(oldest)
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete missing: status=%d, want 404", w.Code)
	}
}

func TestSecurityHeadersAndCSRF(t *testing.T) {
	s, store, cookie := newAuthedTestServer(t)
	id, err := store.Deliver("me@example.com", []byte("From: a@b.c\r\nSubject: Hi\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}

	// List page carries baseline security headers, unique title, and native <dialog>.
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /: status=%d", w.Code)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("missing strict script-src in CSP: %q", csp)
	}
	if w.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Fatalf("missing CORP header: %q", w.Header().Get("Cross-Origin-Resource-Policy"))
	}
	if !strings.Contains(w.Body.String(), "<dialog id=\"amx-modal\"") {
		t.Fatal("expected native <dialog> modal in rendered HTML")
	}

	// Cross-site POST must be rejected by CSRF protection.
	r = httptest.NewRequest("POST", "/mail/"+id+"/delete", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST delete: status=%d, want 403", w.Code)
	}

	// Logout requires POST and sets Clear-Site-Data.
	r = httptest.NewRequest("POST", "/logout", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") != `"cache"` {
		t.Fatalf("POST /logout: status=%d Clear-Site-Data=%q", w.Code, w.Header().Get("Clear-Site-Data"))
	}
}

func TestHandleAttachStreamsAndSandboxes(t *testing.T) {
	s, store, cookie := newAuthedTestServer(t)
	raw := "From: a@example.com\r\n" +
		"Subject: With attachment\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=BOUND\r\n\r\n" +
		"--BOUND\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"hello\r\n" +
		"--BOUND\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Disposition: attachment; filename=\"../../evil.html\"\r\n\r\n" +
		"<b>hi</b>\r\n" +
		"--BOUND--\r\n"
	id, err := store.Deliver("me@example.com", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("GET", "/mail/"+id+"/attach/0", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET attach: status=%d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "evil.html") ||
		strings.Contains(w.Header().Get("Content-Disposition"), "..") {
		t.Fatalf("unsanitized Content-Disposition: %q", w.Header().Get("Content-Disposition"))
	}
	if w.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("attachment CSP = %q", w.Header().Get("Content-Security-Policy"))
	}
	if w.Body.String() != "<b>hi</b>" {
		t.Fatalf("attachment body = %q", w.Body.String())
	}
}
