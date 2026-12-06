// Package release builds a release's files from a checkout (docs/RELEASES.md): resolvers.json, the data, and
// manifest.json, which the release workflow signs. Both are canonical JSON, so the same checkout gives the same
// bytes; the only time in a release is the manifest's built, given by the caller.
package release

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/arngory/niko-resolvers/internal/check"
	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
	"github.com/arngory/niko-resolvers/internal/validate"
)

// The names and caps of a release's files.
const (
	DataName     = "resolvers.json"
	ManifestName = "manifest.json"
	MaxData      = 1 << 20
	MaxManifest  = 4 << 10
	// MaxMeasurements is the most per-vantage summaries an entry carries: the newest
	MaxMeasurements = 16
	// MaxNumber is the largest number a reader takes (2^53)
	MaxNumber = 1 << 53
)

// Data is resolvers.json.
type Data struct {
	// Also: per country, entries of other lists worth trying from it (<list>/<id>), as the country's list says;
	// only entries that are in this release
	Also      map[string][]string `json:"also"`
	Resolvers []Entry             `json:"resolvers"`
	V         int                 `json:"v"`
}

// Entry is one resolver service. The JSON keys of every type here are declared in bytewise order: encoding/json
// writes them in that order, which canonical JSON needs.
type Entry struct {
	ASN []int `json:"asn"`
	// Country is the list the entry is in: a country, or "global"
	Country      string        `json:"country"`
	Endpoints    []Endpoint    `json:"endpoints"`
	Filtering    string        `json:"filtering"`
	ID           string        `json:"id"`
	Measurements []Measurement `json:"measurements"`
	Operator     string        `json:"operator"`
	// Tier: isp, national or global; proposed 2026-12-06 (docs/RELEASES.md §2.4), additive: a reader ignores it
	Tier string `json:"tier"`
}

// Endpoint is one way to reach the service. udp and tcp: IP literals and a port. dot: the host (SNI), the port and
// the addresses to connect to. doh: the URL, its host and the addresses to connect to.
type Endpoint struct {
	Host      string   `json:"host,omitempty"`
	Port      int      `json:"port,omitempty"`
	Transport string   `json:"transport"`
	URL       string   `json:"url,omitempty"`
	V4        []string `json:"v4"`
	V6        []string `json:"v6"`
}

// Measurement is what one vantage point saw of the entry on one day.
type Measurement struct {
	Case0x20    *bool   `json:"case0x20,omitempty"`
	Date        string  `json:"date"`
	Dnstt       *bool   `json:"dnstt,omitempty"`
	EDNS        int     `json:"edns,omitempty"`
	Intercepted *bool   `json:"intercepted,omitempty"`
	Masterdns   *bool   `json:"masterdns,omitempty"`
	MaxAnswer   int     `json:"max_answer,omitempty"`
	ProbeLarge  *bool   `json:"probe_large,omitempty"`
	ProbeSmall  *bool   `json:"probe_small,omitempty"`
	RateQPS     int     `json:"rate_qps,omitempty"`
	Slipstream  *bool   `json:"slipstream,omitempty"`
	TCP         *bool   `json:"tcp,omitempty"`
	Throttled   *bool   `json:"throttled,omitempty"`
	UDP         *bool   `json:"udp,omitempty"`
	Vantage     Vantage `json:"vantage"`

	// okEnds: the endpoints (as nrcheck labels them) through which the measurement saw a tunnel's queries carried: a
	// small probe that came back, or a session that worked. Never written: the build publishes only these
	okEnds      map[string]bool
	label       string // the vantage's label: which vantage it is, never written
	contributor string // the registry's contributor of the vantage point, never written
}

// Vantage is a vantage point as a release names it: never its label, operator or address, and for a project
// vantage point not its AS either.
type Vantage struct {
	ASN     int    `json:"asn,omitempty"`
	Country string `json:"country"`
	Kind    string `json:"kind"`
	Project bool   `json:"project,omitempty"`
}

// OK: the measurement shows the resolver carries a tunnel's queries: dnsprobe's small probe came back from the
// node, or a tunnel session through it worked.
func (m Measurement) OK() bool {
	return isTrue(m.ProbeSmall) || isTrue(m.Dnstt) || isTrue(m.Masterdns) || isTrue(m.Slipstream)
}

// Manifest is manifest.json, before it is signed.
type Manifest struct {
	Built   int64  `json:"built"`
	Epoch   int64  `json:"epoch"`
	Files   []File `json:"files"`
	V       int    `json:"v"`
	Version int64  `json:"version"`
}

// File is a file of a release.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// Build validates the checkout at root as nrcheck validate does and returns resolvers.json, and warnings: the
// measurement files it did not count although they were read.
func Build(root string) ([]byte, []string, error) {
	if err := validate.Repo(root); err != nil {
		return nil, nil, fmt.Errorf("the checkout does not validate: %w", err)
	}
	repo, err := lists.Load(root)
	if err != nil {
		return nil, nil, err
	}
	meas, warns, err := measurements(repo, root)
	if err != nil {
		return nil, nil, err
	}
	d := Data{Also: map[string][]string{}, Resolvers: []Entry{}, V: 1}
	in := map[string]bool{}
	for _, list := range append(slices.Clone(lists.Countries), lists.Global) {
		for _, r := range repo.Lists[list].Resolvers {
			if r.Access != "public" {
				continue
			}
			ms := newest(meas[list+"/"+r.ID])
			if !enough(ms) {
				continue
			}
			// only endpoints a counting measurement saw work are published: one added to a measured entry later
			// is not, until it is measured itself
			eps, err := endpointsOf(list, r, measuredEnds(ms))
			if err != nil {
				return nil, nil, fmt.Errorf("%s/%s: %w", list, r.ID, err)
			}
			if len(eps) == 0 {
				continue
			}
			asn := slices.Sorted(slices.Values(r.ASN))
			if asn == nil {
				asn = []int{}
			}
			d.Resolvers = append(d.Resolvers, Entry{ASN: slices.Compact(asn), Country: list, Endpoints: eps,
				Filtering: r.Filtering, ID: r.ID, Measurements: ms, Operator: r.Operator, Tier: r.Tier})
			in[list+"/"+r.ID] = true
		}
	}
	slices.SortFunc(d.Resolvers, func(a, b Entry) int {
		return cmp.Or(strings.Compare(a.Country, b.Country), strings.Compare(a.ID, b.ID))
	})
	for _, cc := range lists.Countries {
		var also []string
		for _, ref := range repo.Lists[cc].Also {
			if in[ref] {
				also = append(also, ref)
			}
		}
		if len(also) > 0 {
			slices.Sort(also)
			d.Also[cc] = slices.Compact(also)
		}
	}
	b, err := canonical(d)
	if err != nil {
		return nil, nil, err
	}
	if len(b) > MaxData {
		return nil, nil, fmt.Errorf("%s is %d bytes, over the %d a reader takes", DataName, len(b), MaxData)
	}
	return b, warns, nil
}

// MakeManifest returns manifest.json for a release of data.
func MakeManifest(data []byte, epoch, version, built int64) ([]byte, error) {
	switch {
	case epoch < 0 || epoch > MaxNumber:
		return nil, errors.New("epoch: 0 to 2^53 (0 for test vectors only)")
	case version < 1 || version > MaxNumber:
		return nil, errors.New("version: 1 to 2^53")
	case built < 1 || built > MaxNumber:
		return nil, errors.New("built: unix seconds, 1 to 2^53")
	case len(data) > MaxData:
		return nil, fmt.Errorf("%s: over %d bytes", DataName, MaxData)
	}
	sum := sha256.Sum256(data)
	m := Manifest{Built: built, Epoch: epoch, V: 1, Version: version,
		Files: []File{{Name: DataName, SHA256: hex.EncodeToString(sum[:]), Size: len(data)}}}
	b, err := canonical(m)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxManifest {
		return nil, fmt.Errorf("%s: over %d bytes", ManifestName, MaxManifest)
	}
	return b, nil
}

// Write builds both files into dir, and returns Build's warnings.
func Write(root, dir string, epoch, version, built int64) ([]string, error) {
	data, warns, err := Build(root)
	if err != nil {
		return nil, err
	}
	man, err := MakeManifest(data, epoch, version, built)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, DataName), data, 0o644); err != nil {
		return nil, err
	}
	return warns, os.WriteFile(filepath.Join(dir, ManifestName), man, 0o644)
}

// Check refuses what a reader refuses in an endpoint (docs/RELEASES.md «Strict reading»), so that a build never
// writes it: a udp or tcp endpoint with no address, port or with a host or url; a port outside 1..65535; a dot
// endpoint without a port or with a host that is neither an RFC 1123 name nor an IP literal; a doh endpoint whose
// url is not a plain https:// URL; an address that is not a public IP literal (unspecified, loopback, link-local,
// multicast, private), bootstrap addresses included.
func (e Endpoint) Check() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s endpoint: %s", e.Transport, fmt.Sprintf(format, args...))
	}
	if e.Port < 0 || e.Port > 65535 {
		return fail("port %d outside 1..65535", e.Port)
	}
	switch e.Transport {
	case "udp", "tcp":
		if len(e.V4)+len(e.V6) == 0 {
			return fail("no address")
		}
		if e.Port == 0 {
			return fail("no port")
		}
		if e.Host != "" || e.URL != "" {
			return fail("a host or url")
		}
	case "dot":
		if e.Port == 0 {
			return fail("no port")
		}
		if a, err := netip.ParseAddr(e.Host); err == nil {
			if err := lists.CheckPublic(a); err != nil {
				return fail("host: %v", err)
			}
		} else if e.Host != "" && !lists.IsHostname(e.Host) {
			return fail("host %q is neither an RFC 1123 name nor an IP literal", e.Host)
		}
		if e.URL != "" {
			return fail("a url")
		}
	case "doh":
		host, _, err := lists.ParseDoHURL(e.URL)
		if err != nil {
			return fail("url: %v", err)
		}
		if a, err := netip.ParseAddr(host); err == nil {
			if e.Host != "" {
				return fail("host with a url that holds an address")
			}
			if err := lists.CheckPublic(a); err != nil {
				return fail("url: %v", err)
			}
		} else if e.Host != host {
			return fail("host %q is not the url's", e.Host)
		}
	}
	for _, s := range e.V4 {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is4() || a.String() != s {
			return fail("%q is not an IPv4 literal", s)
		} else if err := lists.CheckPublic(a); err != nil {
			return fail("%v", err)
		}
	}
	for _, s := range e.V6 {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.String() != s {
			return fail("%q is not an IPv6 literal", s)
		} else if err := lists.CheckPublic(a); err != nil {
			return fail("%v", err)
		}
	}
	return nil
}

// measuredEnds is the labels of the endpoints the OK summaries of an entry name as carrying a tunnel's queries.
func measuredEnds(ms []Measurement) map[string]bool {
	ok := map[string]bool{}
	for _, m := range ms {
		if m.OK() {
			for l := range m.okEnds {
				ok[l] = true
			}
		}
	}
	return ok
}

// Endpoints turns all of an entry's endpoints into a release's (see endpointsOf).
func Endpoints(r lists.Resolver) ([]Endpoint, error) {
	return endpointsOf("", r, nil)
}

// endpointsOf turns an entry's endpoints into a release's: one per transport and port (udp, tcp), per host and port
// (dot) or per URL (doh), each with its addresses sorted, v4 and v6 apart. udp and tcp carry IP literals only. Of the
// entry's endpoints it takes those whose label (check.Endpoint's, as the measurements name them) is in only, and all
// of them when only is nil; so of the addresses of a merged endpoint, those measured.
func endpointsOf(list string, r lists.Resolver, only map[string]bool) ([]Endpoint, error) {
	type key struct{ transport, host, url string }
	type acc struct {
		ep    Endpoint
		addrs []netip.Addr
	}
	var order []key
	by := map[key]*acc{}
	get := func(k key, ep Endpoint) *acc {
		if a, ok := by[k]; ok {
			return a
		}
		order = append(order, k)
		by[k] = &acc{ep: ep}
		return by[k]
	}
	for i, e := range r.Endpoints {
		if only != nil {
			t := check.TargetsOf(list, lists.Resolver{ID: r.ID, Endpoints: []lists.Endpoint{e}}, map[string]bool{
				"udp": true, "tcp": true, "dot": true, "doh": true})
			if len(t.Endpoints) != 1 || !only[t.Endpoints[0].Label] {
				continue
			}
		}
		var ip []netip.Addr
		if e.IP != "" {
			a, err := netip.ParseAddr(e.IP)
			if err != nil {
				return nil, fmt.Errorf("endpoint %d: ip %q is not an address", i+1, e.IP)
			}
			ip = append(ip, a.Unmap())
		}
		switch {
		case e.UDP != "" || e.TCP != "":
			tr, s := "udp", e.UDP
			if e.TCP != "" {
				tr, s = "tcp", e.TCP
			}
			// lists.Load refuses a name here already; a release never carries one, so check again
			ap, err := lists.ParseAddrPort(s, 53, r.Access)
			if err != nil {
				return nil, fmt.Errorf("endpoint %d: %s carries an IP literal only: %w", i+1, tr, err)
			}
			a := get(key{tr, "", fmt.Sprint(ap.Port())}, Endpoint{Transport: tr, Port: int(ap.Port())})
			a.addrs = append(a.addrs, ap.Addr())
		case e.TLS != "":
			host, port, err := lists.SplitHostPort(e.TLS, 853)
			if err != nil {
				return nil, fmt.Errorf("endpoint %d: %w", i+1, err)
			}
			if h, err := netip.ParseAddr(host); err == nil {
				// DoT by address: the SNI, if any, is its host
				ip = append(ip, h.Unmap())
				host = e.SNI
			}
			a := get(key{"dot", host, fmt.Sprint(port)}, Endpoint{Transport: "dot", Host: host, Port: int(port)})
			a.addrs = append(a.addrs, ip...)
		case e.HTTPS != "":
			host, _, err := lists.ParseDoHURL(e.HTTPS)
			if err != nil {
				return nil, fmt.Errorf("endpoint %d: %w", i+1, err)
			}
			if h, err := netip.ParseAddr(host); err == nil {
				ip = append(ip, h.Unmap())
				host = ""
			}
			a := get(key{"doh", "", e.HTTPS}, Endpoint{Transport: "doh", Host: host, URL: e.HTTPS})
			a.addrs = append(a.addrs, ip...)
		default:
			return nil, fmt.Errorf("endpoint %d: no transport", i+1)
		}
	}
	var out []Endpoint
	for _, k := range order {
		a := by[k]
		slices.SortFunc(a.addrs, netip.Addr.Compare)
		a.ep.V4, a.ep.V6 = []string{}, []string{}
		for _, ip := range slices.Compact(a.addrs) {
			if ip.Is4() {
				a.ep.V4 = append(a.ep.V4, ip.String())
			} else {
				a.ep.V6 = append(a.ep.V6, ip.String())
			}
		}
		if err := a.ep.Check(); err != nil {
			return nil, err
		}
		out = append(out, a.ep)
	}
	slices.SortFunc(out, func(a, b Endpoint) int {
		return cmp.Or(strings.Compare(a.Transport, b.Transport), strings.Compare(a.URL, b.URL),
			strings.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port))
	})
	return out, nil
}

// measurements reads every run and tunnel file under measurements/ into per-vantage summaries, by <list>/<id>.
// Drafts and explicit addresses are left out. A file's date and label are its name's and its country its
// directory's, as CI's authorship check reads them; a file that says otherwise inside is not counted, with a warning
// (nrcheck validate refuses it, so this holds even where validation was skipped).
func measurements(repo *lists.Repo, root string) (map[string][]Measurement, []string, error) {
	out := map[string][]Measurement{}
	var warns []string
	mroot := filepath.Join(root, "measurements")
	dirs, err := os.ReadDir(mroot)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(mroot, d.Name()))
		if err != nil {
			return nil, nil, err
		}
		// a run and a tunnel file of one date and label are one vantage on one day
		stems := map[string]bool{}
		for _, f := range files {
			name := f.Name()
			if s, ok := strings.CutSuffix(name, record.TunnelSuffix); ok {
				stems[s] = true
			} else if s, ok := strings.CutSuffix(name, ".jsonl"); ok {
				stems[s] = true
			}
		}
		cc := d.Name()
		for _, stem := range slices.Sorted(maps.Keys(stems)) {
			base := filepath.Join(mroot, cc, stem)
			date, label, ok := record.SplitName(stem + ".jsonl")
			if !ok {
				warns = append(warns, fmt.Sprintf("%s: not <date>-<label>: not counted", base))
				continue
			}
			var run *record.Run
			var tun *record.Tunnel
			if b, err := os.ReadFile(base + ".jsonl"); err == nil {
				if run, err = record.Parse(bytes.NewReader(b)); err != nil {
					return nil, nil, fmt.Errorf("%s.jsonl: %w", base, err)
				}
				if h := run.Header; h.Date != date || h.Vantage.Label != label || h.Vantage.Country != cc {
					warns = append(warns, fmt.Sprintf("%s.jsonl: its date, label or country is not its name's: not counted", base))
					run = nil
				}
			}
			if b, err := os.ReadFile(base + record.TunnelSuffix); err == nil {
				if tun, err = record.ParseTunnel(b); err != nil {
					return nil, nil, fmt.Errorf("%s%s: %w", base, record.TunnelSuffix, err)
				}
				if tun.Date != date || tun.Vantage.Label != label || tun.Vantage.Country != cc {
					warns = append(warns, fmt.Sprintf("%s%s: its date, label or country is not its name's: not counted", base, record.TunnelSuffix))
					tun = nil
				}
			}
			for ref, m := range summarize(repo, date, label, cc, run, tun) {
				out[ref] = append(out[ref], m)
			}
		}
	}
	return out, warns, nil
}

// summarize turns one vantage's run and tunnel file of one day (either may be nil), of the date, label and country
// their names give, into a summary per entry. Only a registered vantage point counts (data/vantages.yaml): its label
// in the registry since no later than the date, with the registry's country and kind, and for an outside one the
// registry's AS. Any other gives nothing: its files stay in the repository as information, out of releases.
func summarize(repo *lists.Repo, date, label, cc string, run *record.Run, tun *record.Tunnel) map[string]Measurement {
	reg, ok := repo.Vantages[label]
	if !ok || reg.Country != cc || date < reg.Since {
		return nil
	}
	matches := func(v record.Vantage) bool {
		return v.Kind == reg.Kind && (reg.Contributor == lists.Project || v.ASN == reg.ASN)
	}
	if run != nil && !matches(run.Header.Vantage) {
		run = nil
	}
	if tun != nil && !matches(tun.Vantage) {
		tun = nil
	}
	if run == nil && tun == nil {
		return nil
	}
	// a project vantage point is named only as {kind, country, project}; an outside one with the registry's AS
	vant := Vantage{ASN: reg.ASN, Country: reg.Country, Kind: reg.Kind, Project: reg.Contributor == lists.Project}
	out := map[string]Measurement{}
	get := func(ref string) Measurement {
		if m, ok := out[ref]; ok {
			return m
		}
		return Measurement{Date: date, Vantage: vant, label: label, contributor: reg.Contributor, okEnds: map[string]bool{}}
	}
	if run != nil {
		var intercepted *bool
		for _, c := range run.Controls {
			if c.Intercepted != nil {
				intercepted = or(intercepted, *c.Intercepted)
			}
		}
		for _, r := range run.Results {
			if r.List == "addr" || strings.HasSuffix(r.List, "-draft") {
				continue
			}
			ref := r.List + "/" + r.ID
			m := get(ref)
			m.Intercepted = intercepted
			answered := r.Status == "ok"
			switch r.Transport {
			case "udp":
				m.UDP = or(m.UDP, answered)
			case "tcp":
				m.TCP = or(m.TCP, answered)
			}
			switch r.Check {
			case "probe-small":
				m.ProbeSmall = or(m.ProbeSmall, r.Probe == "ok")
				if r.Probe == "ok" {
					m.okEnds[r.Endpoint] = true
				}
			case "probe-large":
				m.ProbeLarge = or(m.ProbeLarge, r.Probe == "ok")
			}
			if r.Probe == "ok" || r.Probe == "small" {
				if r.EDNS > 0 && (m.EDNS == 0 || r.EDNS < m.EDNS) {
					m.EDNS = r.EDNS
				}
				if r.Case != nil {
					m.Case0x20 = or(m.Case0x20, *r.Case)
				}
			}
			if r.Probe == "ok" {
				m.MaxAnswer = max(m.MaxAnswer, r.TXTBytes)
			}
			out[ref] = m
		}
	}
	if tun != nil {
		for _, s := range tun.Sessions {
			m := get(s.Entry)
			ok := s.OK != nil && *s.OK
			if ok {
				m.okEnds[s.Endpoint] = true
			}
			switch s.Engine {
			case "dnstt":
				m.Dnstt = or(m.Dnstt, ok)
			case "masterdns":
				m.Masterdns = or(m.Masterdns, ok)
			case "slipstream":
				m.Slipstream = or(m.Slipstream, ok)
			}
			// throttling seen anywhere wins, at the lowest rate it was seen at; else the highest rate reached
			switch {
			case s.RateQPS == 0:
			case s.Throttled && (!isTrue(m.Throttled) || s.RateQPS < m.RateQPS):
				m.RateQPS, m.Throttled = s.RateQPS, ptr(true)
			case !s.Throttled && !isTrue(m.Throttled) && s.RateQPS > m.RateQPS:
				m.RateQPS, m.Throttled = s.RateQPS, ptr(false)
			}
			out[s.Entry] = m
		}
	}
	return out
}

// newest keeps the latest summary of each vantage point (country, kind, AS, label), the newest first, at most
// MaxMeasurements.
func newest(ms []Measurement) []Measurement {
	ident := func(m Measurement) string {
		return fmt.Sprintf("%s %s %d %s", m.Vantage.Country, m.Vantage.Kind, m.Vantage.ASN, m.label)
	}
	slices.SortFunc(ms, func(a, b Measurement) int {
		return cmp.Or(strings.Compare(b.Date, a.Date), strings.Compare(a.Vantage.Country, b.Vantage.Country),
			strings.Compare(a.Vantage.Kind, b.Vantage.Kind), cmp.Compare(a.Vantage.ASN, b.Vantage.ASN),
			strings.Compare(a.label, b.label))
	})
	seen := map[string]bool{}
	out := []Measurement{}
	for _, m := range ms {
		if !seen[ident(m)] && len(out) < MaxMeasurements {
			seen[ident(m)] = true
			out = append(out, m)
		}
	}
	return out
}

// enough: an OK measurement from a vantage point the project runs, or OK ones from two registered vantage points
// with different contributors and different ASes (docs/RELEASES.md «Outside contributions»), so that neither one
// person with two networks nor two people in one network brings a resolver in.
func enough(ms []Measurement) bool {
	var ok []Measurement
	for _, m := range ms {
		if !m.OK() {
			continue
		}
		if m.Vantage.Project {
			return true
		}
		for _, o := range ok {
			if o.contributor != m.contributor && o.Vantage.ASN != m.Vantage.ASN {
				return true
			}
		}
		ok = append(ok, m)
	}
	return false
}

// canonical writes v as canonical JSON (docs/RELEASES.md «Canonical JSON»): keys in bytewise order (the types
// declare them so), no whitespace, no final newline. A string with invalid UTF-8, a control character, U+2028 or
// U+2029 is refused before encoding: how encoding/json writes those differs from the canonical form, and between Go
// versions.
func canonical(v any) ([]byte, error) {
	if err := checkStrings(reflect.ValueOf(v)); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func checkStrings(v reflect.Value) error {
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x2028 || r == 0x2029 }) {
			return fmt.Errorf("%q: no invalid UTF-8, control characters, U+2028 or U+2029 in a release", s)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return checkStrings(v.Elem())
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if err := checkStrings(v.Index(i)); err != nil {
				return err
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if err := cmp.Or(checkStrings(it.Key()), checkStrings(it.Value())); err != nil {
				return err
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				if err := checkStrings(v.Field(i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func or(p *bool, v bool) *bool {
	return ptr(v || isTrue(p))
}

func isTrue(p *bool) bool { return p != nil && *p }

func ptr(v bool) *bool { return &v }
