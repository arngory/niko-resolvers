// Package record is the format of a run's results (measurements/<cc>/<date>-<label>.jsonl): one JSON object per
// line, the run's header first, then the port-53 controls, then the results per resolver and endpoint, the end last.
// README.md («Results») describes it. Nothing in it says who ran it: no address of the submitter, no client subnet,
// no tunnel zone, no probe key.
package record

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Schema is the version of this format.
const Schema = 1

// Minute is the layout of the times in a run: UTC, to the minute.
const Minute = "2006-01-02T15:04Z"

// Kinds of vantage points.
var VantageKinds = []string{"hosting", "mobile", "wired"}

// Transports nrcheck speaks.
var Transports = []string{"udp", "tcp", "dot", "doh"}

// LabelRe is what a vantage label looks like (it is part of the file name).
var LabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Header is the first line.
type Header struct {
	Type        string  `json:"type"` // "run"
	Schema      int     `json:"schema"`
	Tool        string  `json:"tool"`
	ToolVersion string  `json:"tool_version"`
	Date        string  `json:"date"`    // YYYY-MM-DD, UTC, the day the run started
	Started     string  `json:"started"` // UTC, to the minute (Minute)
	Vantage     Vantage `json:"vantage"`
	Options     Options `json:"options"`
}

// Vantage is where the run was made from, as the submitter describes it.
// A tunnel file (tunnel.go) has the same, in YAML.
type Vantage struct {
	Country  string `json:"country" yaml:"country"`
	Kind     string `json:"kind" yaml:"kind"`
	Label    string `json:"label" yaml:"label"`
	Operator string `json:"operator,omitempty" yaml:"operator,omitempty"`
	ASN      int    `json:"asn,omitempty" yaml:"asn,omitempty"`
}

// Options are what the run did.
type Options struct {
	Transports  []string `json:"transports"`
	Liveness    string   `json:"liveness"` // the name asked for liveness, or "custom"
	Zone        bool     `json:"zone"`     // tunnel-shaped names were asked (the zone itself is not written)
	Probe       bool     `json:"probe"`    // dnsprobe queries were sent
	Draft       bool     `json:"draft"`    // draft entries were included
	Explicit    int      `json:"explicit"` // addresses given with -addr
	Control     bool     `json:"control"`  // the port-53 interception controls ran
	ExitDetail  string   `json:"exit"`     // ip, asn or none
	ASNDB       bool     `json:"asn_db"`   // a local ASN database mapped exits to ASNs
	GapMs       int      `json:"gap_ms"`   // the least time between two queries
	PerEndpoint int      `json:"per_endpoint"`
	IntervalS   int      `json:"interval_s"` // between resolvers
	TimeoutMs   int      `json:"timeout_ms"`
}

// Control is a port-53 interception check: which.opendns.com TXT to OpenDNS, CHAOS id.server to Google.
type Control struct {
	Type      string `json:"type"`  // "control"
	Check     string `json:"check"` // "opendns-which" or "chaos-id-server"
	Transport string `json:"transport"`
	Status    string `json:"status"`
	Rcode     string `json:"rcode,omitempty"`
	RTTMs     int    `json:"rtt_ms,omitempty"`
	// Intercepted: OpenDNS said it is not OpenDNS, or something answered CHAOS id.server for Google. Absent: no
	// answer to tell.
	Intercepted *bool `json:"intercepted,omitempty"`
	// Answer is the TXT, cut to 64 characters, any address in it replaced by "[addr]"
	Answer string `json:"answer,omitempty"`
}

// Result is one query to one endpoint.
type Result struct {
	Type      string `json:"type"` // "result"
	List      string `json:"list"` // "ru", "global", "ru-draft", "addr"
	ID        string `json:"id"`
	Transport string `json:"transport"`
	Endpoint  string `json:"endpoint"`
	// Check: liveness, exit-akamai, exit-google, tunnel-100, tunnel-250, probe-small, probe-large
	Check  string `json:"check"`
	Status string `json:"status"`
	Rcode  string `json:"rcode,omitempty"`
	RTTMs  int    `json:"rtt_ms,omitempty"`
	// Answers counts the answer records; TXTBytes the bytes of TXT data in them
	Answers  int    `json:"answers,omitempty"`
	TXTBytes int    `json:"txt_bytes,omitempty"`
	HTTP     string `json:"http,omitempty"` // DoH: the protocol of the answer, "HTTP/2.0"
	// Exit is the address the resolver asks from (whoami, o-o.myaddr, the probe's view), unless redacted
	Exit     string `json:"exit,omitempty"`
	ExitASN  int    `json:"exit_asn,omitempty"`
	ExitAS   string `json:"exit_as,omitempty"`
	Redacted string `json:"redacted,omitempty"` // why the exit is not written
	// ECS: Google saw a client subnet from the resolver (the subnet itself is never written)
	ECS *bool `json:"ecs,omitempty"`
	// the probe's view of the resolver: EDNS size it sent the node, 0x20
	EDNS  int    `json:"edns,omitempty"`
	Case  *bool  `json:"case0x20,omitempty"`
	Probe string `json:"probe,omitempty"` // ok, small, unclear
}

// EndpointEnd closes an endpoint: how many queries it took, and why it stopped early, if it did.
type EndpointEnd struct {
	Type      string `json:"type"` // "endpoint"
	List      string `json:"list"`
	ID        string `json:"id"`
	Transport string `json:"transport"`
	Endpoint  string `json:"endpoint"`
	Queries   int    `json:"queries"`
	Stopped   string `json:"stopped,omitempty"` // "timeouts", "budget"
}

// End is the last line.
type End struct {
	Type        string `json:"type"` // "end"
	Finished    string `json:"finished"`
	Queries     int    `json:"queries"`
	Interrupted bool   `json:"interrupted,omitempty"`
}

// Statuses a query can end with: never an error's text, which may hold local addresses.
var Statuses = []string{"ok", "timeout", "refused", "reset", "unreachable", "tls", "http", "malformed", "mismatch",
	"resolve", "error", "skipped"}

// Checks a result can be of.
var Checks = []string{"liveness", "exit-akamai", "exit-google", "tunnel-100", "tunnel-250", "probe-small", "probe-large"}

// Run is a whole parsed file.
type Run struct {
	Header    Header
	Controls  []Control
	Results   []Result
	Endpoints []EndpointEnd
	End       *End
}

// Write writes a run as JSON lines.
func Write(w io.Writer, run *Run) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(run.Header); err != nil {
		return err
	}
	for _, c := range run.Controls {
		if err := enc.Encode(c); err != nil {
			return err
		}
	}
	// results then the endpoint's end, endpoint by endpoint, in the order they ran
	ri := 0
	for _, e := range run.Endpoints {
		for ri < len(run.Results) && run.Results[ri].List == e.List && run.Results[ri].ID == e.ID &&
			run.Results[ri].Endpoint == e.Endpoint {
			if err := enc.Encode(run.Results[ri]); err != nil {
				return err
			}
			ri++
		}
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if ri != len(run.Results) {
		return errors.New("results out of their endpoints' order")
	}
	if run.End != nil {
		return enc.Encode(run.End)
	}
	return nil
}

// Parse reads a run, strictly: unknown fields, a missing header or end, lines out of order are errors.
func Parse(r io.Reader) (*Run, error) {
	run := &Run{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	var open *EndpointEnd
	for sc.Scan() {
		n++
		line := sc.Bytes()
		var t struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &t); err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
		if n == 1 && t.Type != "run" {
			return nil, errors.New("line 1: the header (type run) comes first")
		}
		if run.End != nil {
			return nil, fmt.Errorf("line %d: after the end", n)
		}
		var err error
		switch t.Type {
		case "run":
			if n != 1 {
				return nil, fmt.Errorf("line %d: a second header", n)
			}
			err = strict(line, &run.Header)
		case "control":
			var c Control
			if err = strict(line, &c); err == nil {
				if len(run.Results) > 0 || len(run.Endpoints) > 0 {
					return nil, fmt.Errorf("line %d: controls come before the results", n)
				}
				run.Controls = append(run.Controls, c)
			}
		case "result":
			var res Result
			if err = strict(line, &res); err == nil {
				if open != nil && (open.List != res.List || open.ID != res.ID || open.Endpoint != res.Endpoint) {
					return nil, fmt.Errorf("line %d: a result of another endpoint before this one's end", n)
				}
				open = &EndpointEnd{List: res.List, ID: res.ID, Endpoint: res.Endpoint}
				run.Results = append(run.Results, res)
			}
		case "endpoint":
			var e EndpointEnd
			if err = strict(line, &e); err == nil {
				if open != nil && (open.List != e.List || open.ID != e.ID || open.Endpoint != e.Endpoint) {
					return nil, fmt.Errorf("line %d: the end of another endpoint than its results'", n)
				}
				open = nil
				run.Endpoints = append(run.Endpoints, e)
			}
		case "end":
			var e End
			if err = strict(line, &e); err == nil {
				run.End = &e
			}
		default:
			return nil, fmt.Errorf("line %d: unknown type %q", n, t.Type)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errors.New("empty")
	}
	if open != nil {
		return nil, errors.New("results with no endpoint end after them")
	}
	if run.End == nil {
		return nil, errors.New("no end line: the run was cut off")
	}
	return run, nil
}

func strict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Check checks a parsed run's values (not its references to the lists: the caller does that).
func (run *Run) Check() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	h := run.Header
	if h.Schema != Schema || h.Tool != "nrcheck" || h.ToolVersion == "" {
		bad("header: schema %d of nrcheck wanted", Schema)
	}
	day, err := time.Parse(time.DateOnly, h.Date)
	if err != nil {
		bad("header: date %q", h.Date)
	}
	if st, err := time.Parse(Minute, h.Started); err != nil || st.Format(time.DateOnly) != day.Format(time.DateOnly) {
		bad("header: started %q is not %s on the header's date", h.Started, Minute)
	}
	if !regexp.MustCompile(`^[a-z]{2}$`).MatchString(h.Vantage.Country) {
		bad("header: vantage country %q", h.Vantage.Country)
	}
	if !slices.Contains(VantageKinds, h.Vantage.Kind) {
		bad("header: vantage kind %q is not one of %v", h.Vantage.Kind, VantageKinds)
	}
	if !LabelRe.MatchString(h.Vantage.Label) {
		bad("header: vantage label %q", h.Vantage.Label)
	}
	if h.Vantage.ASN < 0 || len(h.Vantage.Operator) > 80 {
		bad("header: vantage operator or ASN")
	}
	for _, tr := range h.Options.Transports {
		if !slices.Contains(Transports, tr) {
			bad("header: transport %q", tr)
		}
	}
	if !slices.Contains([]string{"ip", "asn", "none"}, h.Options.ExitDetail) {
		bad("header: exit detail %q", h.Options.ExitDetail)
	}
	for i, c := range run.Controls {
		if !slices.Contains([]string{"opendns-which", "chaos-id-server"}, c.Check) || !slices.Contains([]string{"udp", "tcp"}, c.Transport) {
			bad("control %d: check %q over %q", i+1, c.Check, c.Transport)
		}
		if !slices.Contains(Statuses, c.Status) {
			bad("control %d: status %q", i+1, c.Status)
		}
		if len(c.Answer) > 64 || strings.Contains(c.Answer, "client-subnet") {
			bad("control %d: answer too long or with a client subnet", i+1)
		}
	}
	for i, r := range run.Results {
		at := fmt.Sprintf("result %d (%s/%s %s)", i+1, r.List, r.ID, r.Check)
		if !slices.Contains(Checks, r.Check) {
			bad("%s: unknown check", at)
		}
		if !slices.Contains(Transports, r.Transport) {
			bad("%s: transport %q", at, r.Transport)
		}
		if !slices.Contains(Statuses, r.Status) {
			bad("%s: status %q", at, r.Status)
		}
		if r.Exit != "" && r.Redacted != "" {
			bad("%s: an exit both written and redacted", at)
		}
		if r.Probe != "" && !slices.Contains([]string{"ok", "small", "unclear"}, r.Probe) {
			bad("%s: probe %q", at, r.Probe)
		}
	}
	for i, e := range run.Endpoints {
		if e.Queries < 0 || e.Queries > 12 {
			bad("endpoint %d (%s/%s): %d queries: at most 12 per endpoint", i+1, e.List, e.ID, e.Queries)
		}
		if e.Stopped != "" && e.Stopped != "timeouts" && e.Stopped != "budget" && e.Stopped != "interrupted" {
			bad("endpoint %d: stopped %q", i+1, e.Stopped)
		}
	}
	return errs
}
