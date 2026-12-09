package mailauth

import (
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dmarc"
)

func TestPolicyDecide(t *testing.T) {
	p := Policy{
		SPFFail:     ActionReject,
		SPFSoftfail: ActionSpam,
		DKIMFail:    ActionInbox,
		DMARCFail:   ActionReject,
		Default:     ActionInbox,
	}
	cases := []struct {
		name string
		r    Results
		want Action
	}{
		{"all pass", Results{SPF: StatusPass, DKIM: StatusPass, DMARC: StatusPass}, ActionInbox},
		{"dmarc fail wins", Results{SPF: StatusFail, DKIM: StatusFail, DMARC: StatusFail}, ActionReject},
		{"spf fail", Results{SPF: StatusFail, DKIM: StatusPass, DMARC: StatusNone}, ActionReject},
		{"spf softfail", Results{SPF: StatusSoftfail, DKIM: StatusPass, DMARC: StatusNone}, ActionSpam},
		{"dkim fail", Results{SPF: StatusPass, DKIM: StatusFail, DMARC: StatusNone}, ActionInbox},
		{"none treated as default", Results{SPF: StatusNone, DKIM: StatusNone, DMARC: StatusNone}, ActionInbox},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := p.Decide(c.r); got != c.want {
				t.Fatalf("Decide() = %s, want %s", got, c.want)
			}
		})
	}
}

func TestAligned(t *testing.T) {
	cases := []struct {
		a, b    string
		relaxed bool
		want    bool
	}{
		{"example.com", "example.com", true, true},
		{"mail.example.com", "example.com", true, true},
		{"mail.example.com", "example.com", false, false},
		{"example.com", "other.com", true, false},
		{"", "example.com", true, false},
		{"mail.example.co.uk", "example.co.uk", true, true},
	}
	for _, c := range cases {
		mode := dmarc.AlignmentStrict
		if c.relaxed {
			mode = dmarc.AlignmentRelaxed
		}
		if got := aligned(c.a, c.b, mode); got != c.want {
			t.Errorf("aligned(%q, %q, %s) = %v, want %v", c.a, c.b, mode, got, c.want)
		}
	}
}

func TestCheckDMARCMultiDKIMAndOrgFallback(t *testing.T) {
	records := map[string]*dmarc.Record{
		"example.com": {
			Policy:          dmarc.PolicyReject,
			SubdomainPolicy: dmarc.PolicyQuarantine,
			SPFAlignment:    dmarc.AlignmentRelaxed,
			DKIMAlignment:   dmarc.AlignmentRelaxed,
		},
	}
	lookup := func(domain string) (*dmarc.Record, error) {
		if rec, ok := records[domain]; ok {
			return rec, nil
		}
		return nil, dmarc.ErrNoPolicy
	}

	t.Run("second DKIM signature aligns", func(t *testing.T) {
		r := Results{
			SPF:         StatusNone,
			DKIM:        StatusPass,
			DKIMDomain:  "esp.net",
			DKIMDomains: []string{"esp.net", "mail.example.com"},
		}
		status, _, pol, alignedDomain := checkDMARC("example.com", r, lookup)
		if status != StatusPass || pol != "reject" || alignedDomain != "mail.example.com" {
			t.Fatalf("got (%s, %q, %q), want (pass, reject, mail.example.com)", status, pol, alignedDomain)
		}
	})

	t.Run("subdomain falls back to org domain and uses sp", func(t *testing.T) {
		r := Results{SPF: StatusFail, DKIM: StatusNone}
		status, _, pol, _ := checkDMARC("news.example.com", r, lookup)
		if status != StatusFail || pol != "quarantine" {
			t.Fatalf("got (%s, %q), want (fail, quarantine)", status, pol)
		}
	})

	t.Run("no DMARC record reports clean reason", func(t *testing.T) {
		r := Results{SPF: StatusNone, DKIM: StatusNone}
		status, detail, _, _ := checkDMARC("nodmarc.example.org", r, lookup)
		if status != StatusNone || detail != "no DMARC record" {
			t.Fatalf("got (%s, %q), want (none, 'no DMARC record')", status, detail)
		}
	})
}

func TestAuthResultsHeaderSanitizesTokens(t *testing.T) {
	r := Results{
		SPF:        StatusFail,
		SPFDomain:  "evil.com\r\nX-Injected: yes",
		DKIM:       StatusNone,
		DMARC:      StatusNone,
		FromDomain: "from.example;bad",
	}
	h := r.AuthResultsHeader("mx.example.com")
	if strings.Contains(h, "\r") || strings.Contains(h, "X-Injected:") && strings.Contains(h, "\nX-Injected") {
		t.Fatalf("header injection not stripped: %q", h)
	}
	if strings.Contains(h, "from.example;bad") {
		t.Fatalf("semicolon not stripped from token: %q", h)
	}
}
