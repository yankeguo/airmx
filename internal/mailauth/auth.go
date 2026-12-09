// Package mailauth verifies inbound messages against SPF, DKIM and DMARC,
// and maps the results to a delivery action through a configurable policy.
package mailauth

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"
	"github.com/zaccone/spf"
	"golang.org/x/net/publicsuffix"
)

// Status is the outcome of a single authentication check.
type Status string

const (
	StatusPass     Status = "pass"
	StatusFail     Status = "fail"
	StatusSoftfail Status = "softfail" // SPF only: weak fail (~all), suspicious but not definitive
	StatusNone     Status = "none"     // no record/signature, neutral, or lookup error
)

// Action is the delivery decision for a message.
type Action string

const (
	ActionReject Action = "reject" // refuse at end of DATA with a 5xx reply
	ActionSpam   Action = "spam"   // deliver into the spam folder
	ActionInbox  Action = "inbox"  // deliver into the inbox
)

func (a Action) Valid() bool {
	switch a {
	case ActionReject, ActionSpam, ActionInbox:
		return true
	}
	return false
}

// Policy maps check failures to delivery actions.
type Policy struct {
	SPFFail     Action `yaml:"spf_fail"`
	SPFSoftfail Action `yaml:"spf_softfail"`
	DKIMFail    Action `yaml:"dkim_fail"`
	DMARCFail   Action `yaml:"dmarc_fail"`
	Default     Action `yaml:"default"`
}

// Results holds the outcome of all checks for one message.
type Results struct {
	SPF         Status
	SPFDetail   string
	SPFDomain   string // domain the SPF check ran against
	DKIM        Status
	DKIMDetail  string
	DKIMDomain  string   // primary passing signature domain (prefers DMARC-aligned)
	DKIMDomains []string // all passing signature domains
	DMARC       Status
	DMARCDetail string
	DMARCPolicy string // policy published by the From domain, if any
	FromDomain  string
}

// Check runs SPF, DKIM and DMARC verification for a message.
//
// clientIP is the remote SMTP peer, mailFrom the envelope sender (possibly
// empty for bounces), raw the complete message as received in DATA.
func Check(clientIP net.IP, mailFrom string, raw []byte) Results {
	var r Results
	r.SPF, r.SPFDetail, r.SPFDomain = checkSPF(clientIP, mailFrom)
	r.DKIM, r.DKIMDetail, r.DKIMDomains = checkDKIM(raw)
	if len(r.DKIMDomains) > 0 {
		r.DKIMDomain = r.DKIMDomains[0]
	}
	r.FromDomain = fromDomain(raw)
	var alignedDKIM string
	r.DMARC, r.DMARCDetail, r.DMARCPolicy, alignedDKIM = checkDMARC(r.FromDomain, r, dmarc.Lookup)
	if alignedDKIM != "" {
		r.DKIMDomain = alignedDKIM
	}
	return r
}

func checkSPF(ip net.IP, mailFrom string) (Status, string, string) {
	if ip == nil {
		return StatusNone, "no client IP", ""
	}
	sender := strings.TrimSpace(mailFrom)
	if sender == "" {
		return StatusNone, "empty envelope sender (bounce)", ""
	}
	at := strings.LastIndex(sender, "@")
	if at < 0 || at == len(sender)-1 {
		return StatusNone, "malformed envelope sender", ""
	}
	domain := strings.ToLower(sender[at+1:])
	res, _, err := spf.CheckHost(ip, domain, sender)
	if err != nil {
		// DNS/parse errors must not penalize the sender.
		return StatusNone, fmt.Sprintf("error: %v", err), domain
	}
	switch res {
	case spf.Pass:
		return StatusPass, "", domain
	case spf.Fail:
		return StatusFail, res.String(), domain
	case spf.Softfail:
		return StatusSoftfail, res.String(), domain
	default: // none, neutral, temperror, permerror
		return StatusNone, res.String(), domain
	}
}

func checkDKIM(raw []byte) (Status, string, []string) {
	vers, err := dkim.Verify(bytes.NewReader(raw))
	if err != nil {
		if errors.Is(err, dkim.ErrTooManySignatures) {
			// Verify still returns the results it computed; use them.
		} else {
			return StatusNone, fmt.Sprintf("error: %v", err), nil
		}
	}
	if len(vers) == 0 {
		return StatusNone, "no signature", nil
	}
	var (
		domains  []string
		seen     = make(map[string]struct{}, len(vers))
		firstErr error
	)
	for _, v := range vers {
		if v.Err == nil {
			d := strings.ToLower(strings.TrimSpace(v.Domain))
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				domains = append(domains, d)
			}
			continue
		}
		if firstErr == nil {
			firstErr = v.Err
		}
	}
	if len(domains) > 0 {
		return StatusPass, "", domains
	}
	return StatusFail, fmt.Sprintf("invalid signature: %v", firstErr), nil
}

// fromDomain extracts the domain of the first From: header address.
func fromDomain(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	addrs, err := msg.Header.AddressList("From")
	if err != nil || len(addrs) == 0 {
		return ""
	}
	at := strings.LastIndex(addrs[0].Address, "@")
	if at < 0 {
		return ""
	}
	return strings.ToLower(addrs[0].Address[at+1:])
}

// lookupDMARC queries the From domain's DMARC record, falling back to its
// organizational domain per RFC 7489 section 6.6.3 when no record exists for
// the subdomain.
func lookupDMARC(from string, lookup func(string) (*dmarc.Record, error)) (rec *dmarc.Record, usedOrg bool, err error) {
	rec, err = lookup(from)
	if err == nil {
		return rec, false, nil
	}
	if !errors.Is(err, dmarc.ErrNoPolicy) {
		return nil, false, err
	}
	org, orgErr := publicsuffix.EffectiveTLDPlusOne(from)
	if orgErr != nil || strings.EqualFold(org, from) {
		return nil, false, dmarc.ErrNoPolicy
	}
	rec, err = lookup(org)
	if err != nil {
		return nil, true, err
	}
	return rec, true, nil
}

func checkDMARC(from string, r Results, lookup func(string) (*dmarc.Record, error)) (Status, string, string, string) {
	if from == "" {
		return StatusNone, "no From domain", "", ""
	}
	rec, usedOrg, err := lookupDMARC(from, lookup)
	if err != nil {
		if errors.Is(err, dmarc.ErrNoPolicy) {
			return StatusNone, "no DMARC record", "", ""
		}
		return StatusNone, fmt.Sprintf("lookup error: %v", err), "", ""
	}
	if rec == nil {
		return StatusNone, "no DMARC record", "", ""
	}
	pol := string(rec.Policy)
	if usedOrg && rec.SubdomainPolicy != "" {
		pol = string(rec.SubdomainPolicy)
	}

	spfOK := r.SPF == StatusPass && aligned(r.SPFDomain, from, rec.SPFAlignment)
	var alignedDKIM string
	if r.DKIM == StatusPass {
		domains := r.DKIMDomains
		if len(domains) == 0 && r.DKIMDomain != "" {
			domains = []string{r.DKIMDomain}
		}
		for _, d := range domains {
			if aligned(d, from, rec.DKIMAlignment) {
				alignedDKIM = d
				break
			}
		}
	}
	if spfOK || alignedDKIM != "" {
		return StatusPass, "", pol, alignedDKIM
	}
	return StatusFail, "no aligned SPF or DKIM pass", pol, ""
}

// aligned reports whether domain a is aligned with domain b per RFC 7489
// section 3.1. Relaxed alignment compares organizational domains.
func aligned(a, b string, mode dmarc.AlignmentMode) bool {
	if a == "" || b == "" {
		return false
	}
	a, b = strings.ToLower(a), strings.ToLower(b)
	if mode == dmarc.AlignmentStrict {
		return a == b
	}
	if a == b {
		return true
	}
	oa, errA := publicsuffix.EffectiveTLDPlusOne(a)
	ob, errB := publicsuffix.EffectiveTLDPlusOne(b)
	return errA == nil && errB == nil && oa == ob
}

// Decide maps check results to a delivery action. DMARC failure takes
// precedence, then SPF (hard fail, then softfail), then DKIM.
func (p Policy) Decide(r Results) Action {
	switch {
	case r.DMARC == StatusFail:
		return p.DMARCFail
	case r.SPF == StatusFail:
		return p.SPFFail
	case r.SPF == StatusSoftfail:
		return p.SPFSoftfail
	case r.DKIM == StatusFail:
		return p.DKIMFail
	default:
		return p.Default
	}
}

// AuthResultsHeader renders an Authentication-Results header value (RFC 8601)
// for injection into the stored message.
func (r Results) AuthResultsHeader(authservID string) string {
	var b strings.Builder
	b.WriteString(sanitizeHeaderToken(authservID))
	fmt.Fprintf(&b, ";\n\tspf=%s", r.SPF)
	if r.SPFDetail != "" {
		fmt.Fprintf(&b, " reason=%q", r.SPFDetail)
	}
	if d := sanitizeHeaderToken(r.SPFDomain); d != "" {
		fmt.Fprintf(&b, " smtp.mailfrom=%s", d)
	}
	fmt.Fprintf(&b, ";\n\tdkim=%s", r.DKIM)
	if r.DKIMDetail != "" {
		fmt.Fprintf(&b, " reason=%q", r.DKIMDetail)
	}
	if d := sanitizeHeaderToken(r.DKIMDomain); d != "" {
		fmt.Fprintf(&b, " header.d=%s", d)
	}
	fmt.Fprintf(&b, ";\n\tdmarc=%s", r.DMARC)
	if r.DMARCDetail != "" {
		fmt.Fprintf(&b, " reason=%q", r.DMARCDetail)
	}
	if p := sanitizeHeaderToken(r.DMARCPolicy); p != "" {
		fmt.Fprintf(&b, " policy.published=%s", p)
	}
	if d := sanitizeHeaderToken(r.FromDomain); d != "" {
		fmt.Fprintf(&b, " header.from=%s", d)
	}
	return b.String()
}

// sanitizeHeaderToken strips CR/LF and whitespace from unquoted header tokens
// derived from remote SMTP input to prevent header injection.
func sanitizeHeaderToken(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || r == ';' {
			return -1
		}
		return r
	}, s)
}

// SpamStatusHeader renders a short X-Spam-Status style summary.
func (r Results) SpamStatusHeader(action Action) string {
	return fmt.Sprintf("action=%s spf=%s dkim=%s dmarc=%s", action, r.SPF, r.DKIM, r.DMARC)
}
