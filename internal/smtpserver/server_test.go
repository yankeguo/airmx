package smtpserver

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	smtp "github.com/emersion/go-smtp"
	"github.com/yankeguo/airmx/internal/mailauth"
	"github.com/yankeguo/airmx/internal/maildir"
)

func TestSessionRcptDeduplicatesAndRejects(t *testing.T) {
	sess := &session{
		opts: Options{
			AcceptsRecipient: func(addr string) bool { return addr == "me@example.com" },
		},
	}

	if err := sess.Rcpt("Me@Example.com ", nil); err != nil {
		t.Fatalf("Rcpt valid: %v", err)
	}
	if err := sess.Rcpt("me@example.com", nil); err != nil {
		t.Fatalf("Rcpt duplicate: %v", err)
	}
	if len(sess.rcpts) != 1 || sess.rcpts[0] != "me@example.com" {
		t.Fatalf("rcpts = %v, want [me@example.com]", sess.rcpts)
	}

	err := sess.Rcpt("other@example.com", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("rejected Rcpt err = %v, want 550 SMTPError", err)
	}
}

func TestSessionDataGuards(t *testing.T) {
	store := maildir.New(t.TempDir())
	sess := &session{
		opts: Options{
			Domain: "mx.example.com",
			Store:  store,
			Policy: mailauth.Policy{Default: mailauth.ActionInbox},
		},
	}

	// Empty recipients must fail with 503.
	err := sess.Data(strings.NewReader("Subject: hi\r\n\r\nbody"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 503 {
		t.Fatalf("no-rcpt Data err = %v, want 503 SMTPError", err)
	}

	// Oversized message must fail with 552.
	sess.rcpts = []string{"me@example.com"}
	big := bytes.Repeat([]byte("a"), MaxMessageBytes+1)
	err = sess.Data(bytes.NewReader(big))
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("oversize Data err = %v, want 552 SMTPError", err)
	}
}

func TestSessionDataDeliversAndCallsHook(t *testing.T) {
	store := maildir.New(t.TempDir())
	var hooked []byte
	sess := &session{
		opts: Options{
			Domain:           "mx.example.com",
			Store:            store,
			AcceptsRecipient: func(string) bool { return true },
			Policy: mailauth.Policy{
				SPFFail:     mailauth.ActionReject,
				SPFSoftfail: mailauth.ActionSpam,
				DKIMFail:    mailauth.ActionInbox,
				DMARCFail:   mailauth.ActionReject,
				Default:     mailauth.ActionInbox,
			},
			OnDeliver: func(raw []byte) { hooked = raw },
		},
	}
	if err := sess.Rcpt("me@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if err := sess.Rcpt("ME@example.com", nil); err != nil {
		t.Fatal(err)
	}
	raw := "Subject: Hello\r\nDate: Tue, 01 Jul 2025 10:00:00 +0000\r\n\r\nbody\r\n"
	if err := sess.Data(strings.NewReader(raw)); err != nil {
		t.Fatalf("Data: %v", err)
	}

	msgs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("delivered %d messages, want 1", len(msgs))
	}
	if !strings.Contains(string(hooked), "Authentication-Results: mx.example.com") {
		t.Fatalf("OnDeliver missing injected headers: %q", string(hooked))
	}
}
