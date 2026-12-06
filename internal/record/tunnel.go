package record

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// TunnelSuffix ends the name of a tunnel file: measurements/<cc>/<date>-<label>.tunnel.yaml.
const TunnelSuffix = ".tunnel.yaml"

// Engines are the tunnels a session can be of.
var Engines = []string{"dnstt", "masterdns", "slipstream"}

// The pace a tunnel session is held to (docs/RELEASES.md «Measuring a rate»): real sessions at modest rates, never a
// flood. MaxSessionQPS is the most queries a second to one resolver, MaxSessionMinutes the longest session.
const (
	MaxSessionQPS     = 50
	MaxSessionMinutes = 15
)

// Tunnel is a tunnel file: what real tunnel sessions through resolvers of the lists did from one vantage point on
// one day. nrcheck does not run tunnels; a person who ran them writes this file by hand. Like a run, it says where
// it was made from only as the submitter describes it, and holds no address of theirs.
type Tunnel struct {
	Schema   int       `yaml:"schema"`
	Date     string    `yaml:"date"` // YYYY-MM-DD, UTC
	Vantage  Vantage   `yaml:"vantage"`
	Sessions []Session `yaml:"sessions"`
}

// Session is one tunnel session through one entry of the lists.
type Session struct {
	// Entry is <list>/<id> of a curated list (never a draft or an explicit address)
	Entry string `yaml:"entry"`
	// Endpoint is the one of the entry's endpoints, as nrcheck labels them (udp://192.0.2.1:53), the session used:
	// required, since a release publishes only endpoints a measurement names
	Endpoint string `yaml:"endpoint"`
	Engine   string `yaml:"engine"`
	// OK: the tunnel carried data both ways through the resolver
	OK      *bool `yaml:"ok"`
	Minutes int   `yaml:"minutes"`
	// RateQPS is the highest steady rate of queries a second the session sent to the resolver; Throttled says the
	// resolver began to throttle at that rate. RateQPS without Throttled: not reached at that rate.
	RateQPS   int    `yaml:"rate_qps,omitempty"`
	Throttled bool   `yaml:"throttled,omitempty"`
	Note      string `yaml:"note,omitempty"`
}

// ParseTunnel reads a tunnel file strictly: unknown fields and a second document are errors.
func ParseTunnel(b []byte) (*Tunnel, error) {
	var t Tunnel
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return nil, err
	}
	var extra any
	if dec.Decode(&extra) == nil {
		return nil, errors.New("more than one YAML document")
	}
	return &t, nil
}

// Check checks a tunnel file's values (not its references to the lists, nor addresses: the caller does that).
func (t *Tunnel) Check() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if t.Schema != Schema {
		bad("schema %d wanted", Schema)
	}
	if d, err := time.Parse(time.DateOnly, t.Date); err != nil {
		bad("date %q is not YYYY-MM-DD", t.Date)
	} else if d.After(time.Now().Add(24 * time.Hour)) {
		bad("date %s is in the future", t.Date)
	}
	errs = append(errs, t.Vantage.check()...)
	if len(t.Sessions) == 0 {
		bad("no sessions")
	}
	for i, s := range t.Sessions {
		at := fmt.Sprintf("session %d (%s %s)", i+1, s.Entry, s.Engine)
		list, id, ok := strings.Cut(s.Entry, "/")
		if !ok || list == "" || id == "" || list == "addr" || strings.HasSuffix(list, "-draft") {
			bad("%s: entry is <list>/<id> of a curated list", at)
		}
		if s.Endpoint == "" || len(s.Endpoint) > 300 {
			bad("%s: endpoint is required: the entry's endpoint the session used, as nrcheck labels it", at)
		}
		if !slices.Contains(Engines, s.Engine) {
			bad("%s: engine is one of %v", at, Engines)
		}
		if s.OK == nil {
			bad("%s: ok is required", at)
		}
		if s.Minutes < 1 || s.Minutes > MaxSessionMinutes {
			bad("%s: minutes 1 to %d", at, MaxSessionMinutes)
		}
		if s.RateQPS < 0 || s.RateQPS > MaxSessionQPS {
			bad("%s: rate_qps at most %d: a session never goes faster", at, MaxSessionQPS)
		}
		if s.Throttled && s.RateQPS == 0 {
			bad("%s: throttled needs the rate_qps it began at", at)
		}
		if len(s.Note) > 200 {
			bad("%s: note up to 200 characters", at)
		}
	}
	return errs
}

func (v Vantage) check() []error {
	var errs []error
	if len(v.Country) != 2 || strings.Trim(v.Country, "abcdefghijklmnopqrstuvwxyz") != "" {
		errs = append(errs, fmt.Errorf("vantage country %q", v.Country))
	}
	if !slices.Contains(VantageKinds, v.Kind) {
		errs = append(errs, fmt.Errorf("vantage kind %q is not one of %v", v.Kind, VantageKinds))
	}
	if !LabelRe.MatchString(v.Label) {
		errs = append(errs, fmt.Errorf("vantage label %q", v.Label))
	}
	if v.ASN < 0 || len(v.Operator) > 80 {
		errs = append(errs, errors.New("vantage operator or ASN"))
	}
	return errs
}

var nameRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})-(.+?)(\.jsonl|\.md|\.tunnel\.yaml)$`)

// SplitName reads a measurement file's name, <date>-<label> and .jsonl, .md or .tunnel.yaml, into its date and
// label. The name, not what the file says inside, is what counts: CI judges authorship by the name.
func SplitName(name string) (date, label string, ok bool) {
	m := nameRe.FindStringSubmatch(name)
	if m == nil || !LabelRe.MatchString(m[2]) {
		return "", "", false
	}
	if _, err := time.Parse(time.DateOnly, m[1]); err != nil {
		return "", "", false
	}
	return m[1], m[2], true
}
