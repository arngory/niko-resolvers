// Package check runs nrcheck's checks against resolvers of the lists, at a fixed, slow pace: it is a tool to check a
// handful of known resolvers from one place, not a scanner.
package check

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/arngory/niko-resolvers/internal/dnsprobe"
	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
)

// The pace's bounds. A run may go slower, never faster.
const (
	MinGap            = time.Second      // between any two queries of a run
	MaxPerEndpoint    = 12               // queries to one endpoint (address and transport)
	MinInterval       = 30 * time.Second // between two resolvers
	StopAfterTimeouts = 2                // timeouts in a row that end an endpoint
)

// Limits is the pace of a run.
type Limits struct {
	Gap         time.Duration
	PerEndpoint int
	Interval    time.Duration
}

// DefaultLimits is the fastest pace allowed, the default.
var DefaultLimits = Limits{Gap: MinGap, PerEndpoint: MaxPerEndpoint, Interval: MinInterval}

// Validate refuses a pace faster than the bounds.
func (l Limits) Validate() error {
	if l.Gap < MinGap {
		return fmt.Errorf("the gap between queries is at least %s", MinGap)
	}
	if l.PerEndpoint < 1 || l.PerEndpoint > MaxPerEndpoint {
		return fmt.Errorf("queries per endpoint: 1 to %d", MaxPerEndpoint)
	}
	if l.Interval < MinInterval {
		return fmt.Errorf("the interval between resolvers is at least %s", MinInterval)
	}
	return nil
}

// Target is one resolver to check.
type Target struct {
	List    string // "ru", "global", "ru-draft", "addr"
	ID      string
	Country string // the operator's country: no Google name for cn
	// Explicit is an address given on the command line; Private, one of RFC 1918 and the like: its exit is never
	// written as an address
	Explicit  bool
	Private   bool
	Endpoints []Endpoint
}

// TargetsOf turns a list entry into a target, keeping the transports asked for.
func TargetsOf(list string, r lists.Resolver, transports map[string]bool) Target {
	t := Target{List: list, ID: r.ID, Country: r.Country}
	for _, e := range r.Endpoints {
		ep, ok := endpointOf(e)
		if ok && transports[ep.Transport] {
			t.Endpoints = append(t.Endpoints, ep)
		}
	}
	return t
}

func endpointOf(e lists.Endpoint) (Endpoint, bool) {
	switch {
	case e.UDP != "" || e.TCP != "":
		tr, s := "udp", e.UDP
		if e.TCP != "" {
			tr, s = "tcp", e.TCP
		}
		ap, err := lists.ParseAddrPort(s, 53, "customers")
		if err != nil {
			return Endpoint{}, false
		}
		return Endpoint{Transport: tr, Label: tr + "://" + ap.String(), Addr: ap.String(), IP: ap.Addr()}, true
	case e.TLS != "":
		host, port, err := net.SplitHostPort(e.TLS)
		if err != nil {
			host, port = strings.Trim(e.TLS, "[]"), "853"
		}
		ep := Endpoint{Transport: "dot", Label: "tls://" + e.TLS, Addr: net.JoinHostPort(host, port), ServerName: host}
		if a, err := netip.ParseAddr(host); err == nil {
			ep.IP = a.Unmap()
			if e.SNI != "" {
				ep.ServerName = e.SNI
				ep.Label += " sni " + e.SNI
			}
		}
		if e.IP != "" {
			a := netip.MustParseAddr(e.IP)
			ep.IP = a
			ep.Addr = net.JoinHostPort(a.String(), port)
			ep.Label += " via " + a.String()
		}
		return ep, true
	case e.HTTPS != "":
		ep := Endpoint{Transport: "doh", Label: e.HTTPS, URL: e.HTTPS}
		if e.IP != "" {
			u := strings.SplitN(strings.TrimPrefix(e.HTTPS, "https://"), "/", 2)[0]
			port := "443"
			if _, p, err := net.SplitHostPort(u); err == nil {
				port = p
			}
			a := netip.MustParseAddr(e.IP)
			ep.IP = a
			ep.Addr = net.JoinHostPort(a.String(), port)
			ep.Label += " via " + a.String()
		}
		return ep, true
	}
	return Endpoint{}, false
}

// DraftTarget is a target of a draft entry: its address over UDP and TCP.
func DraftTarget(cc string, d lists.Draft, transports map[string]bool) Target {
	a := netip.MustParseAddr(d.Address).Unmap()
	t := Target{List: cc + "-draft", ID: d.ID, Country: cc}
	for _, tr := range []string{"udp", "tcp"} {
		if transports[tr] {
			ap := netip.AddrPortFrom(a, 53)
			t.Endpoints = append(t.Endpoints, Endpoint{Transport: tr, Label: tr + "://" + ap.String(), Addr: ap.String(), IP: a})
		}
	}
	return t
}

// ExplicitTarget is an address given with -addr, over UDP and TCP; n numbers it in the run.
func ExplicitTarget(n int, ap netip.AddrPort, transports map[string]bool) Target {
	t := Target{List: "addr", ID: fmt.Sprintf("addr-%d", n), Explicit: true, Private: lists.IsPrivate(ap.Addr())}
	for _, tr := range []string{"udp", "tcp"} {
		if !transports[tr] {
			continue
		}
		label := tr + "://" + ap.String()
		if t.Private {
			label = tr + "://private"
		}
		t.Endpoints = append(t.Endpoints, Endpoint{Transport: tr, Label: label, Addr: ap.String(), IP: ap.Addr()})
	}
	return t
}

// ASNLookup maps an address to its AS, from a local database.
type ASNLookup interface {
	Lookup(netip.Addr) (asn int, org string, ok bool)
}

// Clock is time for the pace; the tests' clock does not sleep.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Config is one run.
type Config struct {
	Header       record.Header
	Targets      []Target
	Liveness     string
	Zone         string
	ProbeKey     []byte
	Control      bool
	ExitDetail   string // ip, asn, none
	Limits       Limits
	Timeout      time.Duration
	ASN          ASNLookup
	VantageCC    string
	ControlAddrs ControlAddrs

	// for the tests
	Clock      Clock
	RootCAs    *x509.CertPool
	LocalAddrs []netip.Addr // the host's own addresses; nil: read from the interfaces
}

// ControlAddrs are where the port-53 controls go: OpenDNS and Google, unless a test says otherwise.
type ControlAddrs struct {
	OpenDNS, Google string
}

// DefaultControlAddrs are the real ones.
var DefaultControlAddrs = ControlAddrs{OpenDNS: "208.67.222.222:53", Google: "8.8.8.8:53"}

type runner struct {
	cfg   Config
	clock Clock
	run   *record.Run
	last  time.Time
	total int
	// client subnets Google reported (ECS) and the host's own addresses: an exit in one of them is the submitter's,
	// not the resolver's. Kept in memory only.
	mine []netip.Prefix
}

// Run runs the checks and returns the run; on ctx's end it stops and returns what it has, marked interrupted.
func Run(ctx context.Context, cfg Config) (*record.Run, error) {
	if err := cfg.Limits.Validate(); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ControlAddrs == (ControlAddrs{}) {
		cfg.ControlAddrs = DefaultControlAddrs
	}
	if cfg.ProbeKey != nil && cfg.Zone == "" {
		return nil, errors.New("a probe key needs a zone")
	}
	r := &runner{cfg: cfg, clock: cfg.Clock, run: &record.Run{Header: cfg.Header}}
	if r.clock == nil {
		r.clock = realClock{}
	}
	local := cfg.LocalAddrs
	if local == nil {
		local = localAddrs()
	}
	for _, a := range local {
		bits := 24
		if a.Is6() {
			bits = 48
		}
		p, _ := a.Prefix(bits)
		r.mine = append(r.mine, p)
	}

	if cfg.Control {
		r.controls(ctx)
	}
	for i, t := range cfg.Targets {
		if ctx.Err() != nil {
			break
		}
		if i > 0 {
			if r.clock.Sleep(ctx, cfg.Limits.Interval) != nil {
				break
			}
		}
		r.target(ctx, t)
	}
	r.redact()
	r.run.End = &record.End{Type: "end", Finished: r.clock.Now().UTC().Format(record.Minute), Queries: r.total,
		Interrupted: ctx.Err() != nil}
	return r.run, nil
}

// wait keeps the gap between queries.
func (r *runner) wait(ctx context.Context) error {
	if r.total > 0 {
		if d := r.last.Add(r.cfg.Limits.Gap).Sub(r.clock.Now()); d > 0 {
			if err := r.clock.Sleep(ctx, d); err != nil {
				return err
			}
		}
	}
	r.last = r.clock.Now()
	r.total++
	return nil
}

func (r *runner) controls(ctx context.Context) {
	for _, c := range []struct {
		check, addr, name string
		class             uint16
	}{
		{"opendns-which", r.cfg.ControlAddrs.OpenDNS, "which.opendns.com.", dns.ClassINET},
		{"chaos-id-server", r.cfg.ControlAddrs.Google, "id.server.", dns.ClassCHAOS},
	} {
		for _, tr := range []string{"udp", "tcp"} {
			if r.wait(ctx) != nil {
				return
			}
			m := new(dns.Msg)
			m.SetQuestion(c.name, dns.TypeTXT)
			m.Question[0].Qclass = c.class
			m.RecursionDesired = true
			ex := newExchanger(Endpoint{Transport: tr, Addr: c.addr}, nil)
			resp, rtt, _, err := r.ask(ctx, ex, m)
			ex.close()
			rec := record.Control{Type: "control", Check: c.check, Transport: tr, Status: statusOf(err)}
			if err == nil {
				rec.Rcode = dns.RcodeToString[resp.Rcode]
				rec.RTTMs = rtt
				txt := txtOf(resp)
				var intercepted bool
				if c.check == "opendns-which" {
					// OpenDNS names its server; anyone else answering for it says so
					intercepted = strings.Contains(strings.ToLower(txt), "not an opendns resolver")
				} else {
					// Google does not answer CHAOS id.server: a TXT is someone else's
					intercepted = txt != ""
				}
				rec.Intercepted = &intercepted
				rec.Answer = scrub(txt, 64)
			}
			r.run.Controls = append(r.run.Controls, rec)
		}
	}
}

// ask sends m and checks the answer is to it.
func (r *runner) ask(ctx context.Context, ex exchanger, m *dns.Msg) (*dns.Msg, int, string, error) {
	m.Id = dns.Id()
	qctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	start := time.Now()
	resp, proto, err := ex.exchange(qctx, m)
	rtt := int(time.Since(start).Milliseconds())
	if err == nil {
		err = sameQuestion(m, resp)
	}
	return resp, rtt, proto, err
}

type endpointRun struct {
	t        Target
	e        Endpoint
	ex       exchanger
	queries  int
	timeouts int
	stopped  string
}

func (r *runner) target(ctx context.Context, t Target) {
	for _, e := range t.Endpoints {
		if ctx.Err() != nil {
			return
		}
		er := &endpointRun{t: t, e: e, ex: newExchanger(e, r.cfg.RootCAs)}
		r.endpoint(ctx, er)
		er.ex.close()
		if er.stopped == "" && ctx.Err() != nil {
			er.stopped = "interrupted"
		}
		r.run.Endpoints = append(r.run.Endpoints, record.EndpointEnd{Type: "endpoint", List: t.List, ID: t.ID,
			Transport: e.Transport, Endpoint: e.Label, Queries: er.queries, Stopped: er.stopped})
	}
}

func (r *runner) endpoint(ctx context.Context, er *endpointRun) {
	lv := r.query(ctx, er, "liveness", dns.Fqdn(r.cfg.Liveness), dns.TypeA)
	if lv == nil {
		return
	}
	if res := r.query(ctx, er, "exit-akamai", "whoami.akamai.net.", dns.TypeA); res != nil && res.resp != nil {
		for _, rr := range res.resp.Answer {
			if a, ok := rr.(*dns.A); ok {
				ip, _ := netip.AddrFromSlice(a.A.To4())
				res.rec.Exit = ip.String()
				break
			}
		}
		r.commit(res)
	}
	// o-o.myaddr.l.google.com is under google.com: inside China, and on paths through it, the GFW forges its answers
	if er.t.Country != "cn" && r.cfg.VantageCC != "cn" {
		if res := r.query(ctx, er, "exit-google", "o-o.myaddr.l.google.com.", dns.TypeTXT); res != nil && res.resp != nil {
			ecs := false
			for _, rr := range res.resp.Answer {
				txt, ok := rr.(*dns.TXT)
				if !ok {
					continue
				}
				for _, s := range txt.Txt {
					if sub, ok := strings.CutPrefix(s, "edns0-client-subnet "); ok {
						// the submitter's own subnet: only that it came is written
						ecs = true
						if p, err := netip.ParsePrefix(strings.TrimSpace(sub)); err == nil {
							r.mine = append(r.mine, p.Masked())
						}
					} else if a, err := netip.ParseAddr(s); err == nil && res.rec.Exit == "" {
						res.rec.Exit = a.Unmap().String()
					}
				}
			}
			res.rec.ECS = &ecs
			r.commit(res)
		}
	}
	if r.cfg.Zone != "" {
		for _, c := range []struct {
			check string
			size  int
		}{{"tunnel-100", 100}, {"tunnel-250", 250}} {
			if res := r.query(ctx, er, c.check, tunnelName(r.cfg.Zone, c.size), dns.TypeTXT); res != nil {
				r.commit(res)
			}
		}
	}
	if r.cfg.Zone != "" && r.cfg.ProbeKey != nil {
		for _, large := range []bool{false, true} {
			check := "probe-small"
			if large {
				check = "probe-large"
			}
			pq := dnsprobe.NewQuery(r.cfg.ProbeKey, r.cfg.Zone, large, r.clock.Now())
			res := r.send(ctx, er, check, pq.Msg)
			if res == nil {
				return
			}
			if res.resp != nil && res.resp.Rcode == dns.RcodeSuccess {
				p := pq.Read(r.cfg.ProbeKey, res.resp)
				res.rec.Probe = p.Outcome
				if p.Outcome != "unclear" {
					res.rec.EDNS = p.EDNS
					res.rec.Case = &p.Case
					res.rec.Exit = p.From.String()
				}
			} else if res.resp != nil {
				res.rec.Probe = "unclear"
			}
			r.commit(res)
		}
	}
}

type pending struct {
	rec  record.Result
	resp *dns.Msg
}

// query asks name over the endpoint; nil when the endpoint is done (stopped, out of budget, or ctx ended). The
// liveness result is committed here; the others by their caller once read.
func (r *runner) query(ctx context.Context, er *endpointRun, check, name string, qtype uint16) *pending {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)
	res := r.send(ctx, er, check, m)
	if res != nil && check == "liveness" {
		r.commit(res)
	}
	return res
}

func (r *runner) send(ctx context.Context, er *endpointRun, check string, m *dns.Msg) *pending {
	if er.stopped != "" {
		return nil
	}
	if er.queries >= r.cfg.Limits.PerEndpoint {
		er.stopped = "budget"
		return nil
	}
	if r.wait(ctx) != nil {
		return nil
	}
	er.queries++
	resp, rtt, proto, err := r.ask(ctx, er.ex, m)
	if ctx.Err() != nil {
		return nil
	}
	rec := record.Result{Type: "result", List: er.t.List, ID: er.t.ID, Transport: er.e.Transport,
		Endpoint: er.e.Label, Check: check, Status: statusOf(err), HTTP: proto}
	if rec.Status == "timeout" {
		er.timeouts++
		if er.timeouts >= StopAfterTimeouts {
			er.stopped = "timeouts"
		}
	} else {
		er.timeouts = 0
	}
	p := &pending{rec: rec}
	if err == nil {
		p.resp = resp
		p.rec.Rcode = dns.RcodeToString[resp.Rcode]
		p.rec.RTTMs = max(rtt, 1)
		p.rec.Answers = len(resp.Answer)
		for _, rr := range resp.Answer {
			if t, ok := rr.(*dns.TXT); ok {
				if b, err := dnsprobe.TXTData(t); err == nil {
					p.rec.TXTBytes += len(b)
				}
			}
		}
	}
	return p
}

// commit adds a result, its exit mapped to an AS.
func (r *runner) commit(p *pending) {
	p.rec.Exit = strings.TrimSpace(p.rec.Exit)
	r.run.Results = append(r.run.Results, p.rec)
}

// redact takes out every exit that is the submitter's (in a client subnet Google reported, or next to the host's
// own addresses), every exit of a private explicit address, and maps the rest to ASes. It runs once, after all
// queries, so that a subnet learned late still covers earlier results.
func (r *runner) redact() {
	targets := map[string]Target{}
	for _, t := range r.cfg.Targets {
		targets[t.List+"/"+t.ID] = t
	}
	for i := range r.run.Results {
		res := &r.run.Results[i]
		if res.Exit == "" {
			continue
		}
		a, err := netip.ParseAddr(res.Exit)
		res.Exit = ""
		if err != nil {
			continue
		}
		a = a.Unmap()
		mine := false
		for _, p := range r.mine {
			if p.Contains(a) {
				mine = true
			}
		}
		if mine {
			res.Redacted = "submitter"
			continue
		}
		if r.cfg.ASN != nil {
			if asn, org, ok := r.cfg.ASN.Lookup(a); ok {
				res.ExitASN, res.ExitAS = asn, scrub(org, 64)
			}
		}
		t := targets[res.List+"/"+res.ID]
		switch {
		case r.cfg.ExitDetail == "none":
			res.ExitASN, res.ExitAS = 0, ""
		case r.cfg.ExitDetail == "asn", t.Explicit && t.Private:
			// a private explicit address is likely the submitter's own router: its exit may be the submitter's
		default:
			res.Exit = a.String()
		}
	}
}

// tunnelName is a name of about size characters under zone, of random base32 labels, as a tunnel's queries look.
func tunnelName(zone string, size int) string {
	zone = dnsprobe.NormalZone(zone)
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	var labels []string
	n := len(zone) + 1
	for n < size-2 {
		l := min(57, size-n-1)
		b := make([]byte, l)
		rand.Read(b)
		for i := range b {
			b[i] = alphabet[int(b[i])%len(alphabet)]
		}
		labels = append(labels, string(b))
		n += l + 1
	}
	return strings.Join(append(labels, zone), ".") + "."
}

func txtOf(m *dns.Msg) string {
	var parts []string
	for _, rr := range m.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			parts = append(parts, strings.Join(t.Txt, " "))
		}
	}
	return strings.Join(parts, " ")
}

// scrub cuts s to n characters and takes out any address in it.
func scrub(s string, n int) string {
	for _, a := range lists.FindAddrs(s) {
		s = strings.ReplaceAll(s, a, "[addr]")
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			ip := p.Addr().Unmap()
			if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip)
			}
		}
	}
	return out
}
