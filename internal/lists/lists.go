// Package lists reads and checks the resolver lists: countries/<cc>/resolvers.yaml and global/resolvers.yaml (the
// curated lists), countries/<cc>/draft-scanned.yaml (addresses found by scanners, never checked by default) and
// data/as-kinds.yaml (what kind of network an AS is, for the drafts). README.md describes the format.
package lists

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/arngory/niko-resolvers/internal/record"
)

// Countries are the countries the repository has lists for. A new country is a directory under countries/ and a
// line here.
var Countries = []string{"cn", "kg", "kz", "ru", "uz"}

// Global is the name of the list of international resolvers used across countries.
const Global = "global"

// File is a curated list.
type File struct {
	// Country is the list's country (lower case ISO 3166-1 alpha-2), or "global".
	Country string `yaml:"country"`
	// Updated is the day the list was last reviewed as a whole, YYYY-MM-DD.
	Updated string `yaml:"updated"`
	// Notes on the country as a whole: what is known of DNS control there, with dates.
	Notes string `yaml:"notes,omitempty"`
	// Also names entries of other lists worth checking from this country, as <list>/<id>.
	Also      []string   `yaml:"also,omitempty"`
	Resolvers []Resolver `yaml:"resolvers"`
	// Excluded says what was left out and why. It never carries an address.
	Excluded []Excluded `yaml:"excluded,omitempty"`
}

// Resolver is one operator's resolver service.
type Resolver struct {
	ID       string `yaml:"id"`
	Operator string `yaml:"operator"`
	// ASN holds the AS numbers of the endpoints' addresses, from DB-IP IP to ASN Lite. Empty for private addresses.
	ASN []int `yaml:"asn,omitempty"`
	// Country is where the operator is (or "zz" for an anycast service with no single home).
	Country   string     `yaml:"country"`
	Endpoints []Endpoint `yaml:"endpoints"`
	Access    string     `yaml:"access"`
	Filtering string     `yaml:"filtering"`
	// Tier is where a client ranks the entry: isp (a provider's resolver for its subscribers or the public), national
	// (a country's own public service such as Yandex or NSDI) or global (anycast). Proposed 2026-12-06 (docs/RELEASES.md
	// §2.4), to be agreed with the client.
	Tier    string   `yaml:"tier"`
	Sources []Source `yaml:"sources"`
	Notes   string   `yaml:"notes,omitempty"`
}

// Endpoint is one way to reach a resolver: exactly one of UDP, TCP, TLS (DoT) and HTTPS (DoH).
type Endpoint struct {
	UDP   string `yaml:"udp,omitempty"`   // address[:port], port 53 by default
	TCP   string `yaml:"tcp,omitempty"`   // address[:port], port 53 by default
	TLS   string `yaml:"tls,omitempty"`   // host[:port], port 853 by default; the host name is the SNI
	HTTPS string `yaml:"https,omitempty"` // the DoH URL
	// IP is the address to connect to for TLS and HTTPS, instead of resolving the host name; the name stays the SNI.
	IP string `yaml:"ip,omitempty"`
	// SNI is the name to verify the certificate against when TLS is given as an address. Without it the address
	// itself is verified and no SNI is sent.
	SNI  string `yaml:"sni,omitempty"`
	Note string `yaml:"note,omitempty"`
}

// Source backs an entry.
type Source struct {
	URL string `yaml:"url"`
	// Kind: first-hand (someone reports what they measured or saw), operator-doc (the operator's own page),
	// secondhand (a retelling, an aggregator, an old list).
	Kind string `yaml:"kind"`
	// Date is the day (or month, YYYY-MM) the source describes or was published, when it says; Checked is the day a
	// maintainer read it.
	Date    string `yaml:"date,omitempty"`
	Checked string `yaml:"checked"`
	Note    string `yaml:"note,omitempty"`
}

// Excluded is something left out of a list on purpose.
type Excluded struct {
	Name   string `yaml:"name"`
	Reason string `yaml:"reason"`
}

// DraftFile is a draft list: open resolvers that scanners found, not services anyone documents.
type DraftFile struct {
	Country   string  `yaml:"country"`
	Status    string  `yaml:"status"`
	Resolvers []Draft `yaml:"resolvers"`
}

// Draft is one scanned address.
type Draft struct {
	ID      string `yaml:"id"`
	Address string `yaml:"address"`
	ASN     int    `yaml:"asn"`
	ASOrg   string `yaml:"as_org"`
	// Class is what the address is, by the evidence below: isp-resolver, isp-infra, business, hosting, subscriber
	// or unknown. subscriber: the evidence shows a subscriber line or pool, not who the subscriber is. cpe (a proven
	// natural person's subscriber line) never gets into a draft. The AS's kind in data/as-kinds.yaml is a hint
	// for a maintainer and never decides a class.
	Class string `yaml:"class"`
	// Evidence is what a public registry, a PTR record or the AS table says that puts the address in its class;
	// quoted as it is. Any class but unknown needs some.
	Evidence []Evidence  `yaml:"evidence,omitempty"`
	Status   string      `yaml:"status"`
	Source   DraftSource `yaml:"source"`
	Notes    string      `yaml:"notes,omitempty"`
}

// Evidence is one fact behind a draft's class.
type Evidence struct {
	// Source is where it was read: ripe-db (a RIPE Database inetnum, by RIPEstat), apnic-rdap, ipinfo (its PTR or
	// org), peeringdb, or as-kinds (data/as-kinds.yaml).
	Source string `yaml:"source"`
	// Field is what was read: netname, descr, status, inetnum, ptr, org, info_type, kind...
	Field string `yaml:"field"`
	// Value is the registry's own text. A registry's natural person's name is never copied: it is written as
	// "registry: assigned to a private person".
	Value string `yaml:"value"`
	// Date is the day it was read, YYYY-MM-DD.
	Date string `yaml:"date"`
}

// DraftSource is the scanner's list the address was read from.
type DraftSource struct {
	Type string `yaml:"type"` // scanner
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
	// Commit pins the list's version, when it lives in a git repository
	Commit string `yaml:"commit,omitempty"`
	// Seen is the date of the list's version the address was read from
	Seen string `yaml:"seen"`
}

// ASKind is a line of data/as-kinds.yaml.
type ASKind struct {
	ASN  int    `yaml:"asn"`
	Name string `yaml:"name"`
	Kind string `yaml:"kind"`
	// State marks a network run by a state body: none of its addresses goes into a draft.
	State bool `yaml:"state,omitempty"`
	// PeeringDB is the network's info_type there (NSP, Cable/DSL/ISP, Content, Enterprise...), when it is listed.
	PeeringDB string `yaml:"peeringdb,omitempty"`
	// Person marks an AS whose holder is a natural person or an individual entrepreneur: the name is left out.
	Person bool   `yaml:"person,omitempty"`
	Note   string `yaml:"note,omitempty"`
}

var (
	accessKinds    = []string{"public", "customers", "unknown"}
	filteringKinds = []string{"none", "blocklist-state", "malware", "ads", "family", "rewrites", "unknown"}
	sourceKinds    = []string{"first-hand", "operator-doc", "secondhand"}
	// asKinds are the kinds of a network in data/as-kinds.yaml: a hint, never a reason to drop an address
	asKinds   = []string{"isp", "isp-infra", "hosting", "enterprise", "unknown"}
	tierKinds = []string{"isp", "national", "global"}
	// peeringDBTypes are the info_type values PeeringDB uses
	peeringDBTypes = []string{"NSP", "Content", "Cable/DSL/ISP", "Enterprise", "Educational/Research", "Non-Profit",
		"Route Server", "Network Services", "Route Collector", "Government"}
	draftClass = []string{"isp-resolver", "isp-infra", "business", "hosting", "subscriber", "unknown"}
	// evidenceSources are where evidence is read from
	evidenceSources = []string{"ripe-db", "apnic-rdap", "ipinfo", "peeringdb", "as-kinds"}

	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	ccRe       = regexp.MustCompile(`^[a-z]{2}$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// Project is the contributor of the project's own vantage points in data/vantages.yaml.
const Project = "project"

// Vantage is a line of data/vantages.yaml, the registry of vantage points whose measurements count towards a release
// (docs/RELEASES.md «Outside contributions»). Only the owner changes it: what a measurement file says of its own
// vantage is the submitter's word, so the registry, not the file, says who made it and from which AS.
type Vantage struct {
	Label   string `yaml:"label"`
	Country string `yaml:"country"`
	Kind    string `yaml:"kind"`
	// Contributor is a short handle the owner assigns; "project" for the project's own
	Contributor string `yaml:"contributor"`
	// GitHubID is the numeric GitHub user id whose pull requests alone may add, change or delete measurements under
	// this label (nrcheck authorship); the owner's for a project vantage point. An id, not a login: a login can be
	// renamed and then taken by someone else. GitHub, the login, is for people reading the file only
	GitHubID int64  `yaml:"github_id"`
	GitHub   string `yaml:"github"`
	// ASN is required for an outside vantage point and refused for a project one: the AS of the project's hosting VPS
	// would name its hoster and narrow down the server
	ASN int `yaml:"asn,omitempty"`
	// Since is the day the owner registered the label, YYYY-MM-DD: measurements dated before it never count, so files
	// filed early under a label someone hoped to be given stay without weight
	Since string `yaml:"since"`
	Note  string `yaml:"note,omitempty"`
}

var (
	contributorRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	loginRe       = regexp.MustCompile(`^[A-Za-z0-9](-?[A-Za-z0-9]){0,38}$`)
)

// ParseVantages reads a registry of vantage points (data/vantages.yaml) from its bytes; empty bytes are an empty
// registry.
func ParseVantages(b []byte) (map[string]Vantage, error) {
	out := map[string]Vantage{}
	if len(bytes.TrimSpace(b)) == 0 {
		return out, nil
	}
	var vs []Vantage
	if err := decodeBytes(b, &vs); err != nil {
		return nil, err
	}
	return out, errors.Join(checkVantages(vs, out)...)
}

// Repo is everything the lists hold, read from a checkout's root.
type Repo struct {
	Root    string
	Lists   map[string]*File      // by country, and "global"
	Drafts  map[string]*DraftFile // by country
	ASKinds map[int]ASKind
	// Vantages is the registry of vantage points, by label
	Vantages map[string]Vantage
}

// Load reads the lists under root and checks them; the error lists every problem found.
func Load(root string) (*Repo, error) {
	r := &Repo{Root: root, Lists: map[string]*File{}, Drafts: map[string]*DraftFile{}, ASKinds: map[int]ASKind{},
		Vantages: map[string]Vantage{}}
	var errs []error
	add := func(path string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}

	kindsPath := filepath.Join(root, "data", "as-kinds.yaml")
	var kinds []ASKind
	if err := decode(kindsPath, &kinds); err != nil {
		add(kindsPath, err)
	} else {
		for _, err := range checkASKinds(kinds, r.ASKinds) {
			add(kindsPath, err)
		}
	}

	// the registry of vantage points: none yet is an empty list; a checkout without the file has none
	vpath := filepath.Join(root, "data", "vantages.yaml")
	if _, err := os.Stat(vpath); err == nil {
		var vs []Vantage
		if err := decode(vpath, &vs); err != nil {
			add(vpath, err)
		} else {
			for _, err := range checkVantages(vs, r.Vantages) {
				add(vpath, err)
			}
		}
	}

	// every directory under countries/ must be a known country, and hold only known files
	dirs, err := os.ReadDir(filepath.Join(root, "countries"))
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		if !d.IsDir() || !slices.Contains(Countries, d.Name()) {
			add(filepath.Join("countries", d.Name()), errors.New("not a country of lists.Countries"))
			continue
		}
		files, _ := os.ReadDir(filepath.Join(root, "countries", d.Name()))
		for _, f := range files {
			if f.Name() != "resolvers.yaml" && f.Name() != "draft-scanned.yaml" {
				add(filepath.Join("countries", d.Name(), f.Name()), errors.New("only resolvers.yaml and draft-scanned.yaml belong here"))
			}
		}
	}

	for _, cc := range append(slices.Clone(Countries), Global) {
		path := filepath.Join(root, "countries", cc, "resolvers.yaml")
		if cc == Global {
			path = filepath.Join(root, "global", "resolvers.yaml")
		}
		var f File
		if err := decode(path, &f); err != nil {
			add(path, err)
			continue
		}
		r.Lists[cc] = &f
		for _, err := range checkFile(cc, &f) {
			add(path, err)
		}

		dpath := filepath.Join(root, "countries", cc, "draft-scanned.yaml")
		if cc == Global {
			continue
		}
		if _, err := os.Stat(dpath); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var df DraftFile
		if err := decode(dpath, &df); err != nil {
			add(dpath, err)
			continue
		}
		r.Drafts[cc] = &df
		for _, err := range checkDrafts(cc, &df, r.ASKinds) {
			add(dpath, err)
		}
	}

	for _, err := range r.crossCheck() {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return r, errors.Join(errs...)
	}
	return r, nil
}

// decode reads one YAML document with no unknown fields.
func decode(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return decodeBytes(b, v)
}

func decodeBytes(b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if dec.Decode(&extra) == nil {
		return errors.New("more than one YAML document")
	}
	return nil
}

func checkASKinds(kinds []ASKind, out map[int]ASKind) []error {
	var errs []error
	for i, k := range kinds {
		at := fmt.Sprintf("entry %d (AS%d)", i+1, k.ASN)
		if k.ASN <= 0 {
			errs = append(errs, fmt.Errorf("%s: asn must be positive", at))
		}
		if _, dup := out[k.ASN]; dup {
			errs = append(errs, fmt.Errorf("%s: listed twice", at))
		}
		if strings.TrimSpace(k.Name) == "" {
			errs = append(errs, fmt.Errorf("%s: name is empty", at))
		}
		if !slices.Contains(asKinds, k.Kind) {
			errs = append(errs, fmt.Errorf("%s: kind %q is not one of %v", at, k.Kind, asKinds))
		}
		if k.Person && k.Name != "an individual's AS" {
			errs = append(errs, fmt.Errorf("%s: person: true, so the name is \"an individual's AS\"", at))
		}
		if !k.Person && LooksLikePerson("name", k.Name) {
			errs = append(errs, fmt.Errorf("%s: the name looks like a natural person's: person: true, and the name left out", at))
		}
		if k.PeeringDB != "" && !slices.Contains(peeringDBTypes, k.PeeringDB) {
			errs = append(errs, fmt.Errorf("%s: peeringdb %q is not one of PeeringDB's info types %v", at, k.PeeringDB, peeringDBTypes))
		}
		if i > 0 && kinds[i-1].ASN >= k.ASN {
			errs = append(errs, fmt.Errorf("%s: entries go by AS number, ascending", at))
		}
		out[k.ASN] = k
	}
	return errs
}

func checkVantages(vs []Vantage, out map[string]Vantage) []error {
	var errs []error
	for i, p := range vs {
		at := fmt.Sprintf("entry %d (%s)", i+1, p.Label)
		if !record.LabelRe.MatchString(p.Label) {
			errs = append(errs, fmt.Errorf("%s: label must match %s", at, record.LabelRe))
		}
		if _, dup := out[p.Label]; dup {
			errs = append(errs, fmt.Errorf("%s: listed twice", at))
		}
		if !ccRe.MatchString(p.Country) {
			errs = append(errs, fmt.Errorf("%s: country must be two lower-case letters", at))
		}
		if !slices.Contains(record.VantageKinds, p.Kind) {
			errs = append(errs, fmt.Errorf("%s: kind %q is not one of %v", at, p.Kind, record.VantageKinds))
		}
		if err := checkDate(p.Since); err != nil {
			errs = append(errs, fmt.Errorf("%s: since: %v", at, err))
		}
		if !loginRe.MatchString(p.GitHub) {
			errs = append(errs, fmt.Errorf("%s: github must be a GitHub login", at))
		}
		if p.GitHubID <= 0 {
			errs = append(errs, fmt.Errorf("%s: github_id must be the account's numeric id", at))
		}
		if !contributorRe.MatchString(p.Contributor) {
			errs = append(errs, fmt.Errorf("%s: contributor must match %s", at, contributorRe))
		}
		switch {
		case p.Contributor == Project && p.ASN != 0:
			errs = append(errs, fmt.Errorf("%s: no asn: a project vantage point never names its AS", at))
		case p.Contributor != Project && p.ASN <= 0:
			errs = append(errs, fmt.Errorf("%s: an outside vantage point needs its asn", at))
		}
		if containsAddr(p.Note) {
			errs = append(errs, fmt.Errorf("%s: no address in the note", at))
		}
		out[p.Label] = p
	}
	return errs
}

func checkFile(name string, f *File) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if f.Country != name {
		bad("country is %q, the file's place says %q", f.Country, name)
	}
	if err := checkDate(f.Updated); err != nil {
		bad("updated: %v", err)
	}
	if len(f.Resolvers) == 0 && f.Notes == "" {
		bad("no resolvers and no notes saying why")
	}
	if containsAddr(f.Notes) {
		bad("notes: no addresses in notes; an address goes in an entry with its source")
	}
	ids := map[string]bool{}
	for i, r := range f.Resolvers {
		at := fmt.Sprintf("resolver %d (%s)", i+1, r.ID)
		if !idRe.MatchString(r.ID) {
			bad("%s: id must match %s", at, idRe)
		}
		if ids[r.ID] {
			bad("%s: id used twice", at)
		}
		ids[r.ID] = true
		if strings.TrimSpace(r.Operator) == "" {
			bad("%s: operator is empty", at)
		}
		if !ccRe.MatchString(r.Country) {
			bad("%s: country must be two lower-case letters", at)
		}
		for _, n := range r.ASN {
			if n <= 0 {
				bad("%s: asn must be positive", at)
			}
		}
		if !slices.Contains(accessKinds, r.Access) {
			bad("%s: access %q is not one of %v", at, r.Access, accessKinds)
		}
		if !slices.Contains(filteringKinds, r.Filtering) {
			bad("%s: filtering %q is not one of %v", at, r.Filtering, filteringKinds)
		}
		switch {
		case !slices.Contains(tierKinds, r.Tier):
			bad("%s: tier %q is not one of %v", at, r.Tier, tierKinds)
		case (name == Global) != (r.Tier == "global"):
			bad("%s: tier %q: an entry is global exactly when it is in global/resolvers.yaml", at, r.Tier)
		}
		if len(r.Sources) == 0 {
			bad("%s: no sources: every entry needs at least one", at)
		}
		for j, s := range r.Sources {
			for _, err := range checkSource(s) {
				bad("%s, source %d: %v", at, j+1, err)
			}
		}
		if len(r.Endpoints) == 0 {
			bad("%s: no endpoints", at)
		}
		for j, e := range r.Endpoints {
			if err := CheckEndpoint(e, r.Access); err != nil {
				bad("%s, endpoint %d: %v", at, j+1, err)
			}
		}
	}
	for i, e := range f.Excluded {
		if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.Reason) == "" {
			bad("excluded %d: name and reason are both needed", i+1)
		}
		if containsAddr(e.Name) || containsAddr(e.Reason) {
			bad("excluded %d: an excluded item never carries an address", i+1)
		}
	}
	return errs
}

func checkSource(s Source) []error {
	var errs []error
	if !strings.HasPrefix(s.URL, "https://") && !strings.HasPrefix(s.URL, "http://") {
		errs = append(errs, fmt.Errorf("url %q is not a web address", s.URL))
	}
	if !slices.Contains(sourceKinds, s.Kind) {
		errs = append(errs, fmt.Errorf("kind %q is not one of %v", s.Kind, sourceKinds))
	}
	if s.Date != "" {
		err := checkDate(s.Date)
		if _, merr := time.Parse("2006-01", s.Date); err != nil && merr != nil {
			errs = append(errs, fmt.Errorf("date: %v (or YYYY-MM when the day is not known)", err))
		}
	}
	if err := checkDate(s.Checked); err != nil {
		errs = append(errs, fmt.Errorf("checked: %v", err))
	}
	return errs
}

// checkDate wants YYYY-MM-DD, not in the future (a day of slack for time zones).
func checkDate(s string) error {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return fmt.Errorf("%q is not YYYY-MM-DD", s)
	}
	if t.After(time.Now().Add(24 * time.Hour)) {
		return fmt.Errorf("%s is in the future", s)
	}
	return nil
}

// CheckEndpoint checks one endpoint of an entry with the given access.
func CheckEndpoint(e Endpoint, access string) error {
	set := 0
	for _, v := range []string{e.UDP, e.TCP, e.TLS, e.HTTPS} {
		if v != "" {
			set++
		}
	}
	if set != 1 {
		return errors.New("exactly one of udp, tcp, tls and https")
	}
	switch {
	case e.UDP != "" || e.TCP != "":
		if e.IP != "" || e.SNI != "" {
			return errors.New("ip and sni are for tls and https only")
		}
		_, err := ParseAddrPort(e.UDP+e.TCP, 53, access)
		return err
	case e.TLS != "":
		host, _, err := splitHostPort(e.TLS, 853)
		if err != nil {
			return err
		}
		if a, err := netip.ParseAddr(host); err == nil {
			if err := checkAddr(a, access); err != nil {
				return err
			}
			if e.IP != "" {
				return errors.New("tls is already an address: no ip")
			}
			if e.SNI != "" && !hostnameRe.MatchString(e.SNI) {
				return fmt.Errorf("sni %q is not a host name", e.SNI)
			}
		} else {
			if !hostnameRe.MatchString(host) {
				return fmt.Errorf("%q is neither an address nor a host name", host)
			}
			if e.SNI != "" {
				return errors.New("sni is for tls given as an address; a host name is its own SNI")
			}
		}
	case e.HTTPS != "":
		host, _, err := ParseDoHURL(e.HTTPS)
		if err != nil {
			return err
		}
		if a, err := netip.ParseAddr(host); err == nil {
			if err := checkAddr(a, access); err != nil {
				return err
			}
		} else if !hostnameRe.MatchString(host) {
			return fmt.Errorf("%q is neither an address nor a host name", host)
		}
		if e.SNI != "" {
			return errors.New("sni is for tls only: the URL's host is the SNI")
		}
	}
	if e.IP != "" {
		a, err := netip.ParseAddr(e.IP)
		if err != nil {
			return fmt.Errorf("ip %q is not an address", e.IP)
		}
		if err := checkAddr(a, access); err != nil {
			return err
		}
	}
	return nil
}

// dohURLRe is the one form of a DoH URL a release carries: https://, a host (a name, an IPv4 address or an IPv6
// address in brackets), a port of 1..65535 if one is given, and a path of plain characters. No userinfo, query or
// fragment, so that no reader can take another host from it than the one shown.
var dohURLRe = regexp.MustCompile(`^https://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:[1-9][0-9]{0,4})?((?:/[A-Za-z0-9._~!$&'()*+,;=:-]*)*)$`)

// ParseDoHURL checks a DoH URL as dohURLRe says and as net/url reads it (the same host, port and nothing else), and
// returns its host (an IPv6 address without brackets) and port (0 when none is given).
func ParseDoHURL(s string) (host string, port int, err error) {
	m := dohURLRe.FindStringSubmatch(s)
	if m == nil {
		return "", 0, fmt.Errorf("%q: https://host[:port]/path only, with no userinfo, query or fragment", s)
	}
	host = strings.Trim(m[1], "[]")
	if m[2] != "" {
		port, _ = strconv.Atoi(m[2][1:])
		if port > 65535 {
			return "", 0, fmt.Errorf("%q: port outside 1..65535", s)
		}
	}
	if strings.HasPrefix(m[1], "[") {
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return "", 0, fmt.Errorf("%q: the bracketed host is not an IPv6 address", s)
		}
	} else if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return "", 0, fmt.Errorf("%q: the host is not an IPv4 address or a name", s)
		}
	} else if !IsHostname(host) {
		return "", 0, fmt.Errorf("%q: the host is neither an IP literal nor a host name", s)
	}
	u, perr := url.Parse(s)
	if perr != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Hostname() != host || u.Port() != strings.TrimPrefix(m[2], ":") {
		return "", 0, fmt.Errorf("%q: not read by net/url as the host and port it shows", s)
	}
	return host, port, nil
}

// IsHostname: a host name of RFC 1123: labels of 1 to 63 letters, digits and hyphens, none starting or ending with a
// hyphen, at most 253 characters, and a last label that is not all digits (so that no IPv4 address is one).
func IsHostname(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// CheckPublic refuses an address no public resolver has: unspecified, loopback, link-local, multicast, private
// (RFC 1918, ULA, CGNAT). The documentation ranges are allowed, for test vectors.
func CheckPublic(a netip.Addr) error {
	return checkAddr(a, "public")
}

// ParseAddrPort reads address[:port] of a plain DNS endpoint: one address, never a name, a range or a subnet.
// Private addresses only for access "customers" (an operator's resolver reachable from inside its network).
func ParseAddrPort(s string, defPort uint16, access string) (netip.AddrPort, error) {
	if strings.ContainsAny(s, "/,* ") || strings.Count(s, "-") > 0 {
		return netip.AddrPort{}, fmt.Errorf("%q: one address only, no subnet, range or list", s)
	}
	host, port, err := splitHostPort(s, defPort)
	if err != nil {
		return netip.AddrPort{}, err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP address", host)
	}
	if err := checkAddr(a, access); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(a.Unmap(), port), nil
}

func checkAddr(a netip.Addr, access string) error {
	a = a.Unmap()
	if a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		a.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%s is not a resolver's address", a)
	}
	if IsPrivate(a) && access != "customers" {
		return fmt.Errorf("%s is private: only an operator's resolver for its customers (access: customers) has one", a)
	}
	return nil
}

// IsPrivate is an address of RFC 1918, RFC 4193 or the shared CGNAT space: one only a network's own customers
// reach.
func IsPrivate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// SplitHostPort splits host[:port] (an IPv6 address in brackets when it has a port) as the lists write it, with
// defPort when there is no port.
func SplitHostPort(s string, defPort uint16) (string, uint16, error) {
	return splitHostPort(s, defPort)
}

func splitHostPort(s string, defPort uint16) (string, uint16, error) {
	if s == "" {
		return "", 0, errors.New("empty")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), defPort, nil
	}
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		i := strings.LastIndex(s, ":")
		if i < 0 {
			return strings.Trim(s, "[]"), defPort, nil
		}
		p, err := strconv.ParseUint(s[i+1:], 10, 16)
		if err != nil || p == 0 {
			return "", 0, fmt.Errorf("%q: bad port", s)
		}
		return strings.Trim(s[:i], "[]"), uint16(p), nil
	}
	return s, defPort, nil
}

func checkDrafts(cc string, f *DraftFile, kinds map[int]ASKind) []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if f.Country != cc {
		bad("country is %q, the file's place says %q", f.Country, cc)
	}
	if f.Status != "draft" {
		bad("status must be draft")
	}
	ids := map[string]bool{}
	for i, d := range f.Resolvers {
		at := fmt.Sprintf("draft %d (%s)", i+1, d.ID)
		if !idRe.MatchString(d.ID) || !strings.HasPrefix(d.ID, "d-") {
			bad("%s: id must start with d- and match %s", at, idRe)
		}
		if ids[d.ID] {
			bad("%s: id used twice", at)
		}
		ids[d.ID] = true
		a, err := ParseAddrPort(d.Address, 53, "public")
		if err != nil {
			bad("%s: %v", at, err)
		} else if a.Port() != 53 || strings.Contains(d.Address, "]:") || strings.Count(d.Address, ":") == 1 {
			bad("%s: address is a bare address", at)
		}
		if d.Status != "draft" {
			bad("%s: status must be draft", at)
		}
		switch {
		case d.Class == "cpe":
			bad("%s: class cpe (a proven natural person's subscriber line) is never listed, not even as a draft; a subscriber line or pool is class subscriber", at)
		case !slices.Contains(draftClass, d.Class):
			bad("%s: class %q: a draft is one of %v", at, d.Class, draftClass)
		case d.Class != "unknown" && len(d.Evidence) == 0:
			bad("%s: class %s needs evidence; with none the class is unknown", at, d.Class)
		}
		if v, bad2 := subscriberPool(d); bad2 {
			bad("%s: evidence %q shows a subscriber pool: the class is subscriber, unless stronger evidence backs another", at, v)
		}
		if LooksLikePerson("as_org", d.ASOrg) {
			bad("%s: as_org looks like a natural person's name", at)
		}
		if LooksLikePerson("notes", d.Notes) {
			bad("%s: notes look like a natural person's name", at)
		}
		if k, ok := kinds[d.ASN]; ok && k.Person && d.ASOrg != k.Name {
			bad("%s: AS%d is a person's: as_org must be %q", at, d.ASN, k.Name)
		}
		for j, e := range d.Evidence {
			for _, err := range checkEvidence(e) {
				bad("%s, evidence %d: %v", at, j+1, err)
			}
		}
		if d.ASN <= 0 {
			bad("%s: asn must be positive", at)
		}
		if k, ok := kinds[d.ASN]; ok && k.State {
			bad("%s: AS%d is run by a state body: its resolvers stay out of the drafts", at, d.ASN)
		}
		if d.Source.Type != "scanner" {
			bad("%s: source.type must be scanner", at)
		}
		if strings.TrimSpace(d.Source.Name) == "" || !strings.HasPrefix(d.Source.URL, "https://") {
			bad("%s: source needs the scanner's name and an https URL", at)
		}
		if d.Source.Commit != "" && !commitRe.MatchString(d.Source.Commit) {
			bad("%s: source.commit is a full commit hash", at)
		}
		if err := checkDate(d.Source.Seen); err != nil {
			bad("%s: source.seen: %v", at, err)
		}
	}
	return errs
}

func checkEvidence(e Evidence) []error {
	var errs []error
	if !slices.Contains(evidenceSources, e.Source) {
		errs = append(errs, fmt.Errorf("source %q is not one of %v", e.Source, evidenceSources))
	}
	if strings.TrimSpace(e.Field) == "" || strings.TrimSpace(e.Value) == "" {
		errs = append(errs, errors.New("field and value are both needed"))
	}
	if len(e.Value) > 300 {
		errs = append(errs, errors.New("value is over 300 bytes: quote the line that matters"))
	}
	if LooksLikePerson(e.Field, e.Value) {
		errs = append(errs, fmt.Errorf("value looks like a natural person's name: write %q (or %q) instead", privatePerson, redactedPTR))
	}
	if err := checkDate(e.Date); err != nil {
		errs = append(errs, fmt.Errorf("date: %v", err))
	}
	return errs
}

// subscriberPool: a listed draft whose evidence shows a subscriber pool must be of class subscriber (fail closed),
// unless a stronger named fact backs its class: an isp-resolver or isp-infra with a PTR that says what the host is, or a business
// whose evidence says legal, business, b2b or corporate.
func subscriberPool(d Draft) (string, bool) {
	if d.Class == "subscriber" {
		return "", false
	}
	if d.Class == "business" && slices.ContainsFunc(d.Evidence, func(e Evidence) bool {
		return slices.ContainsFunc(letterTokens(e.Value), func(t string) bool { return slices.Contains(rules.BusinessMarkers, t) })
	}) {
		return "", false
	}
	if (d.Class == "isp-resolver" || d.Class == "isp-infra") && slices.ContainsFunc(d.Evidence, func(e Evidence) bool { return e.Field == "ptr" }) {
		return "", false
	}
	for _, e := range d.Evidence {
		if SubscriberIndicator(e.Value) {
			return e.Value, true
		}
	}
	return "", false
}

// crossCheck: no address in two entries, "also" names entries that exist.
func (r *Repo) crossCheck() []error {
	var errs []error
	seen := map[netip.Addr]string{}
	note := func(a netip.Addr, where string) {
		if prev, ok := seen[a]; ok && prev != where {
			errs = append(errs, fmt.Errorf("%s is in %s and in %s", a, prev, where))
		}
		seen[a] = where
	}
	for _, name := range sortedKeys(r.Lists) {
		for _, res := range r.Lists[name].Resolvers {
			for _, e := range res.Endpoints {
				for _, a := range endpointAddrs(e) {
					note(a, name+"/"+res.ID)
				}
			}
		}
	}
	for _, cc := range sortedKeys(r.Drafts) {
		for _, d := range r.Drafts[cc].Resolvers {
			if a, err := netip.ParseAddr(d.Address); err == nil {
				note(a.Unmap(), cc+"-draft/"+d.ID)
			}
		}
	}
	for _, name := range sortedKeys(r.Lists) {
		for _, ref := range r.Lists[name].Also {
			list, id, _ := strings.Cut(ref, "/")
			if _, ok := r.Find(list, id); !ok || list == name {
				errs = append(errs, fmt.Errorf("%s: also %q: no such entry in another list", name, ref))
			}
		}
	}
	return errs
}

func endpointAddrs(e Endpoint) []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{e.UDP, e.TCP, e.TLS, e.IP} {
		if s == "" {
			continue
		}
		host, _, err := splitHostPort(s, 53)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(host); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// Find looks an entry up by list name ("ru", "global") and id.
func (r *Repo) Find(list, id string) (Resolver, bool) {
	f, ok := r.Lists[list]
	if !ok {
		return Resolver{}, false
	}
	for _, res := range f.Resolvers {
		if res.ID == id {
			return res, true
		}
	}
	return Resolver{}, false
}

// FindDraft looks a draft up by country and id.
func (r *Repo) FindDraft(cc, id string) (Draft, bool) {
	f, ok := r.Drafts[cc]
	if !ok {
		return Draft{}, false
	}
	for _, d := range f.Resolvers {
		if d.ID == id {
			return d, true
		}
	}
	return Draft{}, false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// containsAddr reports an IP address written anywhere in s.
func containsAddr(s string) bool {
	return len(FindAddrs(s)) > 0
}

// FindAddrs returns the IP addresses written in s (with or without a port or a prefix length).
func FindAddrs(s string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.')
	}) {
		tok = strings.Trim(tok, ".:")
		cands := []string{tok}
		if i := strings.LastIndex(tok, ":"); i > 0 && strings.Count(tok, ":") == 1 {
			cands = append(cands, tok[:i]) // address:port
		}
		for _, c := range cands {
			a, err := netip.ParseAddr(c)
			if err != nil {
				continue
			}
			// a bare number or a time like 12:30 is not an address; an IPv6 address has at least two colons
			if a.Is4() && strings.Count(c, ".") == 3 || a.Is6() && strings.Count(c, ":") >= 2 {
				out = append(out, c)
				break
			}
		}
	}
	return out
}
