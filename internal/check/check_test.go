package check

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/arngory/niko-resolvers/internal/dnsprobe"
	"github.com/arngory/niko-resolvers/internal/record"
)

const zone = "t.zone.test"

// fakeClock moves only when the run sleeps: the pace is checked without waiting for it.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.sleeps = append(c.sleeps, d)
	return ctx.Err()
}

// fake is a resolver that answers nrcheck's names: on UDP, TCP, DoT and DoH, all from one handler.
type fake struct {
	t      *testing.T
	key    []byte
	clock  *fakeClock
	akamai string // whoami.akamai.net's answer
	drop   bool   // answer nothing

	mu      sync.Mutex
	count   map[string]int // queries by server
	arrived []time.Time    // on the fake clock
	names   []string
}

func newFake(t *testing.T, key []byte, clock *fakeClock) *fake {
	return &fake{t: t, key: key, clock: clock, akamai: "198.51.100.7", count: map[string]int{}}
}

func (f *fake) answer(req *dns.Msg, server string) *dns.Msg {
	f.mu.Lock()
	f.count[server]++
	f.arrived = append(f.arrived, f.clock.Now())
	f.names = append(f.names, req.Question[0].Name)
	drop, akamai := f.drop, f.akamai
	f.mu.Unlock()
	if drop {
		return nil
	}
	q := req.Question[0]
	if p := dnsprobe.Answer(f.key, zone, req, netip.MustParseAddr("198.51.100.9"), ednsOf(req), [8]byte{1, 2}); p != nil {
		return p
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}
	switch strings.ToLower(q.Name) {
	case "example.test.":
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP("192.0.2.1")}}
	case "whoami.akamai.net.":
		resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP(akamai)}}
	case "o-o.myaddr.l.google.com.":
		resp.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"198.51.100.8"}},
			&dns.TXT{Hdr: hdr, Txt: []string{"edns0-client-subnet 203.0.113.0/24"}}}
	case "which.opendns.com.":
		resp.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"I am not an OpenDNS resolver."}}}
	case "id.server.":
		resp.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"nsdi-node 10.1.2.3"}}}
	default:
		if strings.HasSuffix(strings.ToLower(q.Name), "."+zone+".") {
			resp.Answer = []dns.RR{&dns.TXT{Hdr: hdr, Txt: []string{"tunnel"}}}
		} else {
			resp.Rcode = dns.RcodeNameError
		}
	}
	return resp
}

func ednsOf(m *dns.Msg) int {
	if o := m.IsEdns0(); o != nil {
		return int(o.UDPSize())
	}
	return 0
}

func (f *fake) handler(server string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if resp := f.answer(req, server); resp != nil {
			w.WriteMsg(resp)
		}
	})
}

func (f *fake) queries(server string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count[server]
}

// serve starts the fake on UDP, TCP, DoT and DoH on 127.0.0.1 and returns their endpoints and the CA to trust.
func (f *fake) serve() (map[string]Endpoint, *x509.CertPool) {
	t := f.t
	cert, pool := testCert(t)
	eps := map[string]Endpoint{}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	start(t, &dns.Server{PacketConn: pc, Handler: f.handler("udp")})
	eps["udp"] = Endpoint{Transport: "udp", Label: "udp://" + pc.LocalAddr().String(), Addr: pc.LocalAddr().String()}

	// TCP on UDP's port, as a resolver has them
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	start(t, &dns.Server{Listener: ln, Handler: f.handler("tcp")})
	eps["tcp"] = Endpoint{Transport: "tcp", Label: "tcp://" + ln.Addr().String(), Addr: ln.Addr().String()}

	tln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	start(t, &dns.Server{Listener: tln, Net: "tcp-tls", Handler: f.handler("dot")})
	eps["dot"] = Endpoint{Transport: "dot", Label: "tls://dot.test", Addr: tln.Addr().String(), ServerName: "dot.test"}

	hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" || req.Unpack(body) != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		resp := f.answer(req, "doh")
		if resp == nil {
			time.Sleep(2 * time.Second)
			return
		}
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	hs.EnableHTTP2 = true
	hs.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	hs.StartTLS()
	t.Cleanup(hs.Close)
	eps["doh"] = Endpoint{Transport: "doh", Label: hs.URL + "/dns-query", URL: hs.URL + "/dns-query"}
	return eps, pool
}

func start(t *testing.T, s *dns.Server) {
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go s.ActivateAndServe()
	<-ready
	t.Cleanup(func() { s.Shutdown() })
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "nrcheck test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"dot.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

type fakeASN struct{}

func (fakeASN) Lookup(a netip.Addr) (int, string, bool) { return 64500, "TEST-AS " + a.String(), true }

func testKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	return key
}

func baseConfig(clock *fakeClock, targets []Target, ctl ControlAddrs, roots *x509.CertPool) Config {
	return Config{
		Header:       record.Header{Type: "run", Schema: record.Schema, Tool: "nrcheck", ToolVersion: "test"},
		Targets:      targets,
		Liveness:     "example.test",
		ExitDetail:   "ip",
		Limits:       DefaultLimits,
		Timeout:      2 * time.Second,
		ControlAddrs: ctl,
		Clock:        clock,
		RootCAs:      roots,
		LocalAddrs:   []netip.Addr{},
	}
}

func output(t *testing.T, run *record.Run) []byte {
	var b bytes.Buffer
	if err := record.Write(&b, run); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Parse(bytes.NewReader(b.Bytes())); err != nil {
		t.Fatalf("the run does not read back: %v\n%s", err, b.String())
	}
	return b.Bytes()
}

// Every transport, every check: the results, and what never reaches them.
func TestTransports(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	key := testKey()
	f := newFake(t, key, clock)
	eps, roots := f.serve()
	var targets []Target
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		targets = append(targets, Target{List: "test", ID: tr, Country: "zz", Endpoints: []Endpoint{eps[tr]}})
	}
	cfg := baseConfig(clock, targets, ControlAddrs{OpenDNS: eps["udp"].Addr, Google: eps["udp"].Addr}, roots)
	cfg.Control = true
	cfg.Zone = zone
	cfg.ProbeKey = key
	cfg.ASN = fakeASN{}
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		want := 7
		if tr == "udp" || tr == "tcp" {
			want += 2 // the controls, over UDP and TCP to the same fake
		}
		if n := f.queries(tr); n != want {
			t.Errorf("%s: %d queries, want %d (liveness, 2 exits, 2 tunnel names, 2 probes)", tr, n, want)
		}
	}
	got := map[string]record.Result{}
	for _, r := range run.Results {
		got[r.ID+" "+r.Check] = r
		if r.Status != "ok" {
			t.Errorf("%s %s: %s", r.ID, r.Check, r.Status)
		}
	}
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		if r := got[tr+" exit-akamai"]; r.Exit != "198.51.100.7" || r.ExitASN != 64500 {
			t.Errorf("%s akamai: %+v", tr, r)
		}
		if r := got[tr+" exit-google"]; r.Exit != "198.51.100.8" || r.ECS == nil || !*r.ECS {
			t.Errorf("%s google: %+v", tr, r)
		}
		if r := got[tr+" probe-small"]; r.Probe != "ok" || r.Exit != "198.51.100.9" || r.EDNS != 1232 {
			t.Errorf("%s probe small: %+v", tr, r)
		}
		if r := got[tr+" probe-large"]; r.Probe != "ok" {
			t.Errorf("%s probe large: %+v", tr, r)
		}
		if r := got[tr+" tunnel-250"]; r.TXTBytes != len("tunnel") {
			t.Errorf("%s tunnel-250: %+v", tr, r)
		}
	}
	if r := got["doh liveness"]; r.HTTP != "HTTP/2.0" {
		t.Errorf("DoH went over %q, not HTTP/2", r.HTTP)
	}
	if len(run.Controls) != 4 {
		t.Fatalf("%d controls", len(run.Controls))
	}
	for _, c := range run.Controls {
		if c.Intercepted == nil || !*c.Intercepted {
			t.Errorf("control %s/%s: not seen as intercepted", c.Check, c.Transport)
		}
		if c.Check == "chaos-id-server" && c.Answer != "nsdi-node [addr]" {
			t.Errorf("control answer %q: the address in it is not taken out", c.Answer)
		}
	}
	// the tunnel names are about the size asked
	for _, n := range f.names {
		if strings.HasSuffix(n, zone+".") && strings.Count(n, ".") > 4 && (len(n) < 95 || len(n) > 252) {
			t.Errorf("a tunnel name of %d characters", len(n))
		}
	}
	out := output(t, run)
	for _, secret := range []string{"203.0.113", "client-subnet", zone, base64.RawURLEncoding.EncodeToString(key),
		base64.StdEncoding.EncodeToString(key), hex.EncodeToString(key), "10.1.2.3"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Errorf("the output holds %q", secret)
		}
	}
	if bytes.Contains(out, key) {
		t.Error("the output holds the probe key's bytes")
	}
}

// An exit in the client subnet Google reported, or next to the host's own address, is the submitter's: not written,
// even when it was asked before the subnet was known.
func TestExitOfTheSubmitter(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	f.akamai = "203.0.113.55"
	eps, roots := f.serve()
	cfg := baseConfig(clock, []Target{{List: "test", ID: "udp", Endpoints: []Endpoint{eps["udp"]}}}, ControlAddrs{}, roots)
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range run.Results {
		if r.Check == "exit-akamai" && (r.Exit != "" || r.Redacted != "submitter") {
			t.Errorf("an exit in the client subnet: %+v", r)
		}
	}
	if out := output(t, run); bytes.Contains(out, []byte("203.0.113")) {
		t.Errorf("the output holds the client subnet:\n%s", out)
	}

	cfg.LocalAddrs = []netip.Addr{netip.MustParseAddr("198.51.100.200")}
	cfg.Clock = &fakeClock{}
	f.mu.Lock()
	f.akamai = "198.51.100.7"
	f.mu.Unlock()
	run, err = Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range run.Results {
		if r.Exit != "" {
			t.Errorf("an exit next to the host's own address written: %+v", r)
		}
	}
}

// A private address given with -addr is likely the submitter's router: its exit goes out as an AS at most.
func TestPrivateExplicit(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	eps, roots := f.serve()
	ep := eps["udp"]
	ep.Label = "udp://private"
	cfg := baseConfig(clock, []Target{{List: "addr", ID: "addr-1", Explicit: true, Private: true, Endpoints: []Endpoint{ep}}}, ControlAddrs{}, roots)
	cfg.ASN = fakeASN{}
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range run.Results {
		if r.Exit != "" {
			t.Errorf("the exit of a private explicit address written: %+v", r)
		}
		if strings.HasPrefix(r.Check, "exit-") && r.ExitASN != 64500 {
			t.Errorf("no AS for the exit: %+v", r)
		}
	}
}

// The pace: a second between queries, 30 s between resolvers, whatever the network does.
func TestPace(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	eps, roots := f.serve()
	targets := []Target{
		{List: "test", ID: "a", Endpoints: []Endpoint{eps["udp"], eps["tcp"]}},
		{List: "test", ID: "b", Endpoints: []Endpoint{eps["dot"]}},
		{List: "test", ID: "c", Endpoints: []Endpoint{eps["doh"]}},
	}
	cfg := baseConfig(clock, targets, ControlAddrs{OpenDNS: eps["udp"].Addr, Google: eps["tcp"].Addr}, roots)
	cfg.Control = true
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	arrived := append([]time.Time{}, f.arrived...)
	f.mu.Unlock()
	if len(arrived) < 10 {
		t.Fatalf("only %d queries", len(arrived))
	}
	for i := 1; i < len(arrived); i++ {
		if d := arrived[i].Sub(arrived[i-1]); d < time.Second {
			t.Errorf("queries %d and %d %s apart", i-1, i, d)
		}
	}
	intervals := 0
	for _, d := range clock.sleeps {
		if d == 30*time.Second {
			intervals++
		}
	}
	if intervals != len(targets)-1 {
		t.Errorf("%d pauses of 30 s between %d resolvers", intervals, len(targets))
	}
}

func TestLimits(t *testing.T) {
	for _, l := range []Limits{
		{Gap: 500 * time.Millisecond, PerEndpoint: 12, Interval: 30 * time.Second},
		{Gap: time.Second, PerEndpoint: 13, Interval: 30 * time.Second},
		{Gap: time.Second, PerEndpoint: 0, Interval: 30 * time.Second},
		{Gap: time.Second, PerEndpoint: 12, Interval: 10 * time.Second},
	} {
		if l.Validate() == nil {
			t.Errorf("%+v passed", l)
		}
		if _, err := Run(context.Background(), Config{Limits: l}); err == nil {
			t.Errorf("Run took %+v", l)
		}
	}
	if err := (Limits{Gap: 2 * time.Second, PerEndpoint: 3, Interval: time.Minute}).Validate(); err != nil {
		t.Errorf("a slower pace refused: %v", err)
	}
}

// A lower budget per endpoint holds: no more queries reach the server.
func TestBudget(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, testKey(), clock)
	eps, roots := f.serve()
	cfg := baseConfig(clock, []Target{{List: "test", ID: "a", Endpoints: []Endpoint{eps["tcp"]}}}, ControlAddrs{}, roots)
	cfg.Limits.PerEndpoint = 3
	cfg.Zone = zone
	cfg.ProbeKey = testKey()
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := f.queries("tcp"); n != 3 {
		t.Errorf("%d queries with a budget of 3", n)
	}
	if e := run.Endpoints[0]; e.Queries != 3 || e.Stopped != "budget" {
		t.Errorf("endpoint %+v", e)
	}
}

// Two timeouts in a row end an endpoint; the status says timeout, never the error's text.
func TestStopAfterTimeouts(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	f.drop = true
	eps, roots := f.serve()
	cfg := baseConfig(clock, []Target{{List: "test", ID: "a", Endpoints: []Endpoint{eps["udp"], eps["doh"]}}}, ControlAddrs{}, roots)
	cfg.Timeout = 150 * time.Millisecond
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"udp", "doh"} {
		if n := f.queries(s); n != 2 {
			t.Errorf("%s: %d queries to a silent resolver, want 2", s, n)
		}
	}
	for _, e := range run.Endpoints {
		if e.Queries != 2 || e.Stopped != "timeouts" {
			t.Errorf("endpoint %+v", e)
		}
	}
	for _, r := range run.Results {
		if r.Status != "timeout" {
			t.Errorf("status %q", r.Status)
		}
	}
}

// A refused connection is "refused"; the local address and port of the attempt go nowhere.
func TestErrorsCarryNoAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	clock := &fakeClock{}
	cfg := baseConfig(clock, []Target{{List: "test", ID: "a", Endpoints: []Endpoint{{Transport: "tcp", Label: "tcp://closed", Addr: addr}}}}, ControlAddrs{}, nil)
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Results) == 0 || run.Results[0].Status != "refused" {
		t.Fatalf("results %+v", run.Results)
	}
	if out := output(t, run); bytes.Contains(out, []byte("127.0.0.1")) {
		t.Errorf("an address in the output:\n%s", out)
	}
}

// A DoT certificate that does not match fails as "tls", and nothing is asked over it.
func TestTLSVerified(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	eps, _ := f.serve()
	cfg := baseConfig(clock, []Target{{List: "test", ID: "a", Endpoints: []Endpoint{eps["dot"], eps["doh"]}}}, ControlAddrs{}, x509.NewCertPool())
	run, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range run.Results {
		if r.Status != "tls" {
			t.Errorf("%s with an untrusted certificate: %s", r.Transport, r.Status)
		}
	}
	if f.queries("dot")+f.queries("doh") != 0 {
		t.Error("queries went over an unverified connection")
	}
}

// No Google name for a resolver in China, nor from China.
func TestNoGoogleNameForChina(t *testing.T) {
	clock := &fakeClock{}
	f := newFake(t, nil, clock)
	eps, roots := f.serve()
	cfg := baseConfig(clock, []Target{{List: "cn", ID: "a", Country: "cn", Endpoints: []Endpoint{eps["udp"]}}}, ControlAddrs{}, roots)
	run, _ := Run(context.Background(), cfg)
	for _, r := range run.Results {
		if r.Check == "exit-google" {
			t.Error("o-o.myaddr.l.google.com asked of a Chinese resolver")
		}
	}
}

func TestTunnelName(t *testing.T) {
	for _, size := range []int{100, 250} {
		n := tunnelName(zone, size)
		if len(n) < size-5 || len(n) > size+1 || !strings.HasSuffix(n, "."+zone+".") {
			t.Errorf("%d: %d characters: %s", size, len(n), n)
		}
		for _, l := range strings.Split(strings.TrimSuffix(n, "."+zone+"."), ".") {
			if len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz234567") != "" {
				t.Errorf("label %q", l)
			}
		}
	}
}
