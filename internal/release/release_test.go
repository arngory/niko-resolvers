package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
)

// entry is a curated entry with one UDP endpoint at 192.0.2.<n>.
func entry(id, access, n string) string {
	return `
  - id: ` + id + `
    operator: Example ` + id + `
    asn: [64500]
    country: ru
    endpoints:
      - udp: 192.0.2.` + n + `
    access: ` + access + `
    filtering: none
    tier: isp
    sources:
      - url: https://example.test/` + id + `
        kind: operator-doc
        checked: 2026-12-01
`
}

// fixture is a checkout: entries of every kind the build must take or leave, and measurements of them.
func fixture(t *testing.T, ru string) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, s string) {
		p := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("data/as-kinds.yaml", "- asn: 64501\n  name: Example Hosting\n  kind: hosting\n")
	// the owner's registry: alice also runs alice2 in another AS; dave is another person in alice's AS; eve is not
	// registered
	write("data/vantages.yaml", `
- {label: proj-1, country: ru, kind: hosting, contributor: project, github: project-gh, github_id: 3001, since: 2026-12-01}
- {label: alice, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 3002, since: 2026-12-01, asn: 64501}
- {label: alice2, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 3002, since: 2026-12-01, asn: 64599}
- {label: dave, country: ru, kind: mobile, contributor: dave, github: dave-gh, github_id: 3004, since: 2026-12-01, asn: 64501}
- {label: bob, country: ru, kind: wired, contributor: bob, github: bob-gh, github_id: 3005, since: 2026-12-01, asn: 64502}
- {label: carol, country: kz, kind: mobile, contributor: carol, github: carol-gh, github_id: 3006, since: 2026-12-01, asn: 64503}
`)
	for _, cc := range lists.Countries {
		if cc != "ru" && cc != "kz" {
			write("countries/"+cc+"/resolvers.yaml", "country: "+cc+"\nupdated: 2026-12-05\nnotes: none yet\nresolvers: []\n")
		}
	}
	write("countries/kz/resolvers.yaml", "country: kz\nupdated: 2026-12-05\nnotes: none yet\nalso: [global/g, ru/unmeasured, ru/pub]\nresolvers: []\n")
	write("global/resolvers.yaml", "country: global\nupdated: 2026-12-05\nresolvers:"+`
  - id: g
    operator: Example Global
    asn: [64510, 64509]
    country: us
    endpoints:
      - udp: 203.0.113.53
      - udp: 2001:db8::53
      - udp: 203.0.113.54
      - tcp: 203.0.113.53
      - tls: dot.example.test
        ip: 203.0.113.53
      - tls: dot.example.test
        ip: 2001:db8::53
      - tls: 203.0.113.55
      - https: https://doh.example.test/dns-query
      - https: https://doh.example.test/dns-query
        ip: 203.0.113.56
    access: public
    filtering: malware
    tier: global
    sources:
      - url: https://example.test/g
        kind: operator-doc
        checked: 2026-12-01
`)
	write("countries/ru/resolvers.yaml", "country: ru\nupdated: 2026-12-05\nresolvers:"+ru)
	write("countries/ru/draft-scanned.yaml", `country: ru
status: draft
resolvers:
  - id: d-198-51-100-1
    address: "198.51.100.1"
    asn: 64501
    as_org: Example Hosting
    class: hosting
    evidence:
      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-01}
    status: draft
    source:
      type: scanner
      name: example
      url: https://example.test/scan
      seen: 2026-12-01
`)
	write("measurements/README.md", "results\n")

	probe := func(list, id, n, outcome string) record.Result {
		ep := "udp://192.0.2." + n + ":53"
		if list == "ru-draft" {
			ep = "udp://198.51.100.1:53"
		}
		yes := true
		return record.Result{Type: "result", List: list, ID: id, Transport: "udp", Endpoint: ep, Check: "probe-small",
			Status: "ok", Rcode: "NOERROR", Probe: outcome, EDNS: 1232, Case: &yes, TXTBytes: 43}
	}
	run := func(date, label, kind string, asn int, results ...record.Result) {
		r := &record.Run{
			Header: record.Header{Type: "run", Schema: 1, Tool: "nrcheck", ToolVersion: "0.1.0", Date: date,
				Started: date + "T10:00Z", Vantage: record.Vantage{Country: "ru", Kind: kind, Label: label, ASN: asn},
				Options: record.Options{Transports: []string{"udp"}, Liveness: "example.com", Zone: true, Probe: true,
					ExitDetail: "none", GapMs: 1000, PerEndpoint: 12, IntervalS: 30, TimeoutMs: 5000}},
			End: &record.End{Type: "end", Finished: date + "T10:10Z", Queries: len(results)},
		}
		for _, res := range results {
			r.Results = append(r.Results, res)
			r.Endpoints = append(r.Endpoints, record.EndpointEnd{Type: "endpoint", List: res.List, ID: res.ID,
				Transport: res.Transport, Endpoint: res.Endpoint, Queries: 1})
		}
		var b bytes.Buffer
		if err := record.Write(&b, r); err != nil {
			t.Fatal(err)
		}
		write("measurements/ru/"+date+"-"+label+".jsonl", b.String())
		write("measurements/ru/"+date+"-"+label+".md", record.Summary(r))
	}
	// the project's vantage point: one OK measurement is enough
	run("2026-12-01", "proj-1", "hosting", 0,
		probe("ru", "pub", "1", "ok"), probe("ru", "cust", "2", "ok"), probe("ru", "unk", "3", "ok"),
		probe("ru", "fails", "5", "unclear"), probe("ru-draft", "d-198-51-100-1", "", "ok"))
	// outside vantage points: one is not enough, two in different ASes are
	run("2026-12-02", "alice", "mobile", 64501, probe("ru", "outside-one", "6", "ok"), probe("ru", "outside-two", "7", "ok"))
	write("measurements/ru/2026-12-03-bob.tunnel.yaml", `schema: 1
date: 2026-12-03
vantage: {country: ru, kind: wired, label: bob, asn: 64502}
sessions:
  - entry: ru/outside-two
    endpoint: udp://192.0.2.7:53
    engine: dnstt
    ok: true
    minutes: 10
    rate_qps: 30
  - entry: global/g
    endpoint: udp://203.0.113.53:53
    engine: slipstream
    ok: true
    minutes: 5
    rate_qps: 20
    throttled: true
  - entry: global/g
    endpoint: udp://203.0.113.53:53
    engine: masterdns
    ok: false
    minutes: 5
`)
	// each of these entries has alice's OK session and one more that must not count with it
	entryN := map[string]string{"two-as": "9", "same-as": "10", "unregistered": "11", "bad-as": "12"}
	session := func(date, vantage string, ids ...string) string {
		s := "schema: 1\ndate: " + date + "\nvantage: " + vantage + "\nsessions:\n"
		for _, id := range ids {
			s += "  - {entry: ru/" + id + ", endpoint: \"udp://192.0.2." + entryN[id] + ":53\", engine: dnstt, ok: true, minutes: 3}\n"
		}
		return s
	}
	write("measurements/ru/2026-12-02-alice.tunnel.yaml", session("2026-12-02",
		"{country: ru, kind: mobile, label: alice, asn: 64501}", "two-as", "same-as", "unregistered", "bad-as"))
	write("measurements/ru/2026-12-03-alice2.tunnel.yaml", session("2026-12-03",
		"{country: ru, kind: mobile, label: alice2, asn: 64599}", "two-as")) // the same person in another AS
	write("measurements/ru/2026-12-03-dave.tunnel.yaml", session("2026-12-03",
		"{country: ru, kind: mobile, label: dave, asn: 64501}", "same-as")) // another person in the same AS
	write("measurements/ru/2026-12-03-eve.tunnel.yaml", session("2026-12-03",
		"{country: ru, kind: mobile, label: eve, asn: 64504}", "unregistered")) // not in the registry
	write("measurements/ru/2026-12-05-bob.tunnel.yaml", session("2026-12-05",
		"{country: ru, kind: wired, label: bob, asn: 64999}", "bad-as")) // an AS other than the registry's
	write("measurements/kz/2026-12-04-carol.tunnel.yaml", `schema: 1
date: 2026-12-04
vantage: {country: kz, kind: mobile, label: carol, asn: 64503}
sessions:
  - entry: global/g
    endpoint: udp://203.0.113.53:53
    engine: dnstt
    ok: true
    minutes: 3
`)
	return root
}

var allEntries = entry("pub", "public", "1") + entry("cust", "customers", "2") + entry("unk", "unknown", "3") +
	entry("unmeasured", "public", "4") + entry("fails", "public", "5") + entry("outside-one", "public", "6") +
	entry("outside-two", "public", "7") + entry("spoof", "public", "8") + entry("two-as", "public", "9") +
	entry("same-as", "public", "10") + entry("unregistered", "public", "11") + entry("bad-as", "public", "12")

func TestBuildTakesAndLeaves(t *testing.T) {
	b, _, err := Build(fixture(t, allEntries))
	if err != nil {
		t.Fatal(err)
	}
	var d Data
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range d.Resolvers {
		got = append(got, e.Country+"/"+e.ID)
	}
	// left out: the draft, customers and unknown access, no measurement, a failed probe, one outside vantage; and
	// with a second one that does not count: one contributor in two ASes, two contributors in one AS, an
	// unregistered label, an AS other than the registry's
	if want := "global/g ru/outside-two ru/pub"; strings.Join(got, " ") != want {
		t.Fatalf("entries %v, want %s", got, want)
	}
	if strings.Contains(string(b), "198.51.100.1") || strings.Contains(string(b), "d-198") {
		t.Error("a draft is in the release")
	}
	if a := d.Also["kz"]; strings.Join(a, " ") != "global/g ru/pub" {
		t.Errorf("also kz %v: only entries in the release", a)
	}

	// tier is carried as the lists have it, in the sorted order of an entry's keys (after operator)
	if d.Resolvers[0].Tier != "global" || d.Resolvers[2].Tier != "isp" {
		t.Errorf("tiers %q, %q", d.Resolvers[0].Tier, d.Resolvers[2].Tier)
	}
	if !strings.Contains(string(b), `"operator":"Example Global","tier":"global"}`) {
		t.Error("tier does not follow operator in the canonical JSON")
	}
	g := d.Resolvers[0]
	if len(g.Measurements) != 2 || g.Measurements[0].Date != "2026-12-04" || g.Measurements[0].Vantage.Country != "kz" {
		t.Fatalf("global/g's measurements, newest first: %+v", g.Measurements)
	}
	bob := g.Measurements[1]
	if !isTrue(bob.Slipstream) || bob.Masterdns == nil || *bob.Masterdns || bob.Dnstt != nil ||
		bob.RateQPS != 20 || !isTrue(bob.Throttled) {
		t.Errorf("bob's sessions through global/g: %+v", bob)
	}
	pub := d.Resolvers[2].Measurements[0]
	if !pub.Vantage.Project || pub.Vantage.ASN != 0 || !isTrue(pub.ProbeSmall) || pub.ProbeLarge != nil || pub.EDNS != 1232 ||
		!isTrue(pub.Case0x20) || !isTrue(pub.UDP) || pub.TCP != nil || pub.MaxAnswer != 43 {
		t.Errorf("ru/pub's run: %+v", pub)
	}
	two := d.Resolvers[1].Measurements
	if len(two) != 2 || two[0].Vantage.Project || two[0].RateQPS != 30 || two[0].Throttled == nil || *two[0].Throttled {
		t.Errorf("ru/outside-two: %+v", two)
	}
	if strings.Contains(string(b), `"project":true`) && strings.Contains(string(b), `"asn":64500,"country":"ru","kind":"hosting"`) {
		t.Error("a project vantage point with its AS")
	}
	// nor does an unregistered vantage point or one that disagrees with the registry
	for _, s := range []string{"64504", "64999"} {
		if strings.Contains(string(b), s) {
			t.Errorf("AS %s is in the release", s)
		}
	}
	// a vantage's label and operator never reach a release
	for _, s := range []string{"alice", "bob", "carol", "proj-1"} {
		if strings.Contains(string(b), s) {
			t.Errorf("the label %s is in the release", s)
		}
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	root := fixture(t, allEntries)
	a, b := t.TempDir(), t.TempDir()
	if _, err := Write(root, a, 1, 7, 1764892800); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(root, b, 1, 7, 1764892800); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{DataName, ManifestName} {
		x, _ := os.ReadFile(filepath.Join(a, name))
		y, _ := os.ReadFile(filepath.Join(b, name))
		if len(x) == 0 || !bytes.Equal(x, y) {
			t.Errorf("%s differs between two builds", name)
		}
		checkCanonical(t, name, x)
	}
	data, _ := os.ReadFile(filepath.Join(a, DataName))
	man, _ := os.ReadFile(filepath.Join(a, ManifestName))
	sum := sha256.Sum256(data)
	want := `{"built":1764892800,"epoch":1,"files":[{"name":"resolvers.json","sha256":"` + hex.EncodeToString(sum[:]) +
		`","size":` + strings.TrimSpace(string(must(json.Marshal(len(data))))) + `}],"v":1,"version":7}`
	if string(man) != want {
		t.Errorf("manifest\n%s\nwant\n%s", man, want)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// checkCanonical: no whitespace, no final newline, every object's keys in bytewise order.
func checkCanonical(t *testing.T, name string, b []byte) {
	t.Helper()
	var c bytes.Buffer
	if err := json.Compact(&c, b); err != nil || !bytes.Equal(c.Bytes(), b) {
		t.Errorf("%s: not compact", name)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		obj     bool
		last    string
		wantKey bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		top := len(stack) - 1
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				if top >= 0 && stack[top].obj {
					stack[top].wantKey = true
				}
				stack = append(stack, frame{obj: v == '{', wantKey: true})
			} else {
				stack = stack[:top]
			}
			continue
		case string:
			if top >= 0 && stack[top].obj && stack[top].wantKey {
				if v <= stack[top].last {
					t.Errorf("%s: key %q after %q", name, v, stack[top].last)
				}
				stack[top].last, stack[top].wantKey = v, false
				continue
			}
		}
		if top >= 0 && stack[top].obj {
			stack[top].wantKey = true
		}
	}
}

func TestEmptyWithoutMeasurements(t *testing.T) {
	root := fixture(t, allEntries)
	os.RemoveAll(filepath.Join(root, "measurements"))
	os.MkdirAll(filepath.Join(root, "measurements"), 0o755)
	b, _, err := Build(root)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"also":{},"resolvers":[],"v":1}` {
		t.Errorf("no measurements: %s", b)
	}
}

func TestBuildRefusesNameForUDP(t *testing.T) {
	ru := strings.Replace(allEntries, "udp: 192.0.2.1\n", "udp: dns.example.test\n", 1)
	if _, _, err := Build(fixture(t, ru)); err == nil || !strings.Contains(err.Error(), "not an IP address") {
		t.Errorf("a udp endpoint by name: %v", err)
	}
	// and the conversion itself, whatever the lists let through
	for _, e := range []lists.Endpoint{{UDP: "dns.example.test"}, {TCP: "dns.example.test:53"}} {
		r := lists.Resolver{ID: "x", Access: "public", Endpoints: []lists.Endpoint{e}}
		if _, err := Endpoints(r); err == nil || !strings.Contains(err.Error(), "IP literal only") {
			t.Errorf("%+v: %v", e, err)
		}
	}
}

// a build never writes what the reader's strict reading refuses (docs/RELEASES.md §2.2)
func TestEndpointCheck(t *testing.T) {
	for name, e := range map[string]Endpoint{
		"udp without address": {Transport: "udp", Port: 53, V4: []string{}, V6: []string{}},
		"tcp without address": {Transport: "tcp", Port: 53},
		"negative port":       {Transport: "udp", Port: -1, V4: []string{"192.0.2.1"}, V6: []string{}},
		"port over 65535":     {Transport: "dot", Port: 65536, V4: []string{}, V6: []string{}},
		"dot without port":    {Transport: "dot", Host: "dot.example.test", V4: []string{}, V6: []string{}},
		"doh over http":       {Transport: "doh", URL: "http://doh.example.test/dns-query", V4: []string{}, V6: []string{}},
		"doh without url":     {Transport: "doh", V4: []string{}, V6: []string{}},
		"doh userinfo":        {Transport: "doh", Host: "doh.example.test", URL: "https://x/y@z?", V4: []string{}, V6: []string{}},
		"doh other host":      {Transport: "doh", Host: "other.example.test", URL: "https://doh.example.test/dns-query", V4: []string{}, V6: []string{}},
		"doh address, host":   {Transport: "doh", Host: "203.0.113.1", URL: "https://203.0.113.1/dns-query", V4: []string{}, V6: []string{}},
		"doh private url":     {Transport: "doh", URL: "https://10.0.0.1/dns-query", V4: []string{}, V6: []string{}},
		"dot bad host":        {Transport: "dot", Host: "dot_x.example.test", Port: 853, V4: []string{}, V6: []string{}},
		"dot private host":    {Transport: "dot", Host: "192.168.0.1", Port: 853, V4: []string{}, V6: []string{}},
		"udp with host":       {Transport: "udp", Host: "x.example.test", Port: 53, V4: []string{"192.0.2.1"}, V6: []string{}},
		"udp without port":    {Transport: "udp", V4: []string{"192.0.2.1"}, V6: []string{}},
		"unspecified":         {Transport: "udp", Port: 53, V4: []string{"0.0.0.0"}, V6: []string{}},
		"loopback":            {Transport: "udp", Port: 53, V4: []string{"127.0.0.1"}, V6: []string{}},
		"link-local v6":       {Transport: "tcp", Port: 53, V4: []string{}, V6: []string{"fe80::1"}},
		"multicast":           {Transport: "udp", Port: 53, V4: []string{"224.0.0.251"}, V6: []string{}},
		"RFC 1918":            {Transport: "udp", Port: 53, V4: []string{"172.16.0.1"}, V6: []string{}},
		"ULA":                 {Transport: "udp", Port: 53, V4: []string{}, V6: []string{"fd12::1"}},
		"CGNAT":               {Transport: "udp", Port: 53, V4: []string{"100.127.0.1"}, V6: []string{}},
		"bootstrap, private":  {Transport: "dot", Host: "dot.example.test", Port: 853, V4: []string{"10.1.1.1"}, V6: []string{}},
		"v4 in v6":            {Transport: "udp", Port: 53, V4: []string{}, V6: []string{"::ffff:192.0.2.1"}},
		"v6 in v4":            {Transport: "udp", Port: 53, V4: []string{"2001:db8::1"}, V6: []string{}},
	} {
		if err := e.Check(); err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
	// and the conversion, whatever the lists let through
	for _, e := range []lists.Endpoint{{HTTPS: "http://doh.example.test/dns-query"}, {UDP: "192.0.2.1:0"}} {
		r := lists.Resolver{ID: "x", Access: "public", Endpoints: []lists.Endpoint{e}}
		if _, err := Endpoints(r); err == nil {
			t.Errorf("%+v: not refused", e)
		}
	}
	// the documentation ranges stay allowed, for test vectors
	for _, good := range []Endpoint{
		{Transport: "dot", Port: 853, V4: []string{}, V6: []string{}},
		{Transport: "dot", Host: "dot.example.test", Port: 853, V4: []string{"198.51.100.1"}, V6: []string{"2001:db8::53"}},
		{Transport: "udp", Port: 53, V4: []string{"192.0.2.1", "203.0.113.9"}, V6: []string{}},
		{Transport: "doh", URL: "https://[2001:db8::1]:8443/dns-query", V4: []string{}, V6: []string{}},
		{Transport: "doh", Host: "doh.example.test", URL: "https://doh.example.test/dns-query", V4: []string{"203.0.113.1"}, V6: []string{}},
	} {
		if err := good.Check(); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
}

// the curated lists never hold what a reader refuses: validate and build both stop at it
func TestBuildRefusesNonPublicAddressesAndOddURLs(t *testing.T) {
	for from, to := range map[string]string{
		"udp: 203.0.113.54\n":                                           "udp: 100.64.0.1\n",
		"        ip: 203.0.113.56\n":                                    "        ip: 10.0.0.1\n",
		"      - tls: 203.0.113.55\n":                                   "      - tls: 224.0.0.1\n",
		"      - https: https://doh.example.test/dns-query\n":           "      - https: https://x/y@z?\n",
		"      - https: https://doh.example.test/dns-query\n        ip": "      - https: https://127.0.0.1/dns-query\n        ip",
	} {
		root := fixture(t, allEntries)
		path := filepath.Join(root, "global", "resolvers.yaml")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), from) {
			t.Fatalf("%q is not in the fixture", from)
		}
		os.WriteFile(path, []byte(strings.Replace(string(b), from, to, 1)), 0o644)
		if _, _, err := Build(root); err == nil {
			t.Errorf("%q: built", to)
		}
	}
}

func TestEndpoints(t *testing.T) {
	// all of an entry's endpoints, merged: what Build takes of them is the measured ones (below)
	repo, err := lists.Load(fixture(t, allEntries))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := repo.Find("global", "g")
	eps, err := Endpoints(r)
	if err != nil {
		t.Fatal(err)
	}
	var d Data
	d.Resolvers = []Entry{{Endpoints: eps, ASN: r.ASN}}
	got, _ := json.Marshal(d.Resolvers[0].Endpoints)
	want := `[` +
		`{"host":"doh.example.test","transport":"doh","url":"https://doh.example.test/dns-query","v4":["203.0.113.56"],"v6":[]},` +
		`{"port":853,"transport":"dot","v4":["203.0.113.55"],"v6":[]},` +
		`{"host":"dot.example.test","port":853,"transport":"dot","v4":["203.0.113.53"],"v6":["2001:db8::53"]},` +
		`{"port":53,"transport":"tcp","v4":["203.0.113.53"],"v6":[]},` +
		`{"port":53,"transport":"udp","v4":["203.0.113.53","203.0.113.54"],"v6":["2001:db8::53"]}]`
	if string(got) != want {
		t.Errorf("endpoints\n%s\nwant\n%s", got, want)
	}
	// the build sorts the AS numbers
	b, _, err := Build(fixture(t, allEntries))
	if err != nil {
		t.Fatal(err)
	}
	var built Data
	json.Unmarshal(b, &built)
	for _, e := range built.Resolvers {
		if e.ID == "g" && (len(e.ASN) != 2 || e.ASN[0] != 64509) {
			t.Errorf("asn %v: sorted", e.ASN)
		}
	}
}

func TestManifestBounds(t *testing.T) {
	for _, tc := range []struct{ epoch, version, built int64 }{
		{-1, 1, 1}, {1, 0, 1}, {1, 1, 0}, {1, MaxNumber + 1, 1}, {MaxNumber + 1, 1, 1},
	} {
		if _, err := MakeManifest([]byte("{}"), tc.epoch, tc.version, tc.built); err == nil {
			t.Errorf("%+v taken", tc)
		}
	}
}

func TestCanonicalRefuses(t *testing.T) {
	for _, s := range []string{"a\tb", "a b", "a\xffb"} {
		if _, err := canonical(Entry{Operator: s}); err == nil {
			t.Errorf("%q taken", s)
		}
	}
}

// The repository as it is builds.
func TestRepository(t *testing.T) {
	b, _, err := Build("../..")
	if err != nil {
		t.Fatal(err)
	}
	// the measurements of phase B (ru-hosting-1, 2026-12-05): six entries, and of each only the addresses a session
	// named and carried
	var d Data
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range d.Resolvers {
		var s []string
		for _, ep := range e.Endpoints {
			s = append(s, ep.Transport+fmt.Sprint(ep.V4)+fmt.Sprint(ep.V6))
		}
		got[e.Country+"/"+e.ID] = strings.Join(s, " ")
	}
	want := map[string]string{
		"global/cloudflare": "tcp[1.1.1.1][]",
		"global/google":     "tcp[8.8.8.8][] udp[8.8.8.8][]",
		"global/quad9":      "tcp[9.9.9.9][] udp[9.9.9.9][]",
		"ru/msk-ix":         "tcp[62.76.76.62][] udp[62.76.76.62][]",
		"ru/nsdi":           "tcp[195.208.4.1][] udp[195.208.4.1 195.208.5.1][]",
		"ru/yandex-basic":   "tcp[77.88.8.1 77.88.8.8][] udp[77.88.8.1 77.88.8.8][]",
	}
	if !maps.Equal(got, want) {
		t.Errorf("entries and endpoints\n%v\nwant\n%v", got, want)
	}
}

// Measurements are bound to endpoints: one added to a measured entry later is not published until a measurement
// names it, and one a session names that the entry does not have is refused.
func TestOnlyMeasuredEndpointsAreReleased(t *testing.T) {
	build := func(ru string) Entry {
		t.Helper()
		b, _, err := Build(fixture(t, ru))
		if err != nil {
			t.Fatal(err)
		}
		var d Data
		json.Unmarshal(b, &d)
		for _, e := range d.Resolvers {
			if e.Country == "ru" && e.ID == "pub" {
				return e
			}
		}
		t.Fatal("ru/pub is not in the release")
		return Entry{}
	}
	// ru/pub has one endpoint, measured; an attacker's second one, with another address and a DoH one, is not published
	added := strings.Replace(allEntries, "      - udp: 192.0.2.1\n",
		"      - udp: 192.0.2.1\n      - udp: 192.0.2.99\n      - tcp: 192.0.2.1\n      - https: https://added.example.test/dns-query\n", 1)
	e := build(added)
	got, _ := json.Marshal(e.Endpoints)
	if want := `[{"port":53,"transport":"udp","v4":["192.0.2.1"],"v6":[]}]`; string(got) != want {
		t.Errorf("endpoints of an entry with added ones: %s, want %s", got, want)
	}
	// and with none measured, the entry is left out
	if got, err := endpointsOf("ru", lists.Resolver{ID: "x", Endpoints: []lists.Endpoint{{UDP: "192.0.2.1"}}}, map[string]bool{}); err != nil || len(got) != 0 {
		t.Errorf("no measured endpoint: %v %v", got, err)
	}
	// a session names an endpoint the entry has not: validate refuses it
	root := fixture(t, allEntries)
	os.WriteFile(filepath.Join(root, "measurements/ru/2026-12-05-proj-1.tunnel.yaml"), []byte(`schema: 1
date: 2026-12-05
vantage: {country: ru, kind: hosting, label: proj-1}
sessions:
  - {entry: ru/pub, endpoint: "udp://192.0.2.99:53", engine: dnstt, ok: true, minutes: 3}
`), 0o644)
	if _, _, err := Build(root); err == nil || !strings.Contains(err.Error(), "has no endpoint") {
		t.Errorf("a session of a foreign endpoint: %v", err)
	}
	// and one that names none
	os.WriteFile(filepath.Join(root, "measurements/ru/2026-12-05-proj-1.tunnel.yaml"), []byte(`schema: 1
date: 2026-12-05
vantage: {country: ru, kind: hosting, label: proj-1}
sessions:
  - {entry: ru/pub, engine: dnstt, ok: true, minutes: 3}
`), 0o644)
	if _, _, err := Build(root); err == nil || !strings.Contains(err.Error(), "endpoint is required") {
		t.Errorf("a session of no endpoint: %v", err)
	}
}

// A file under a project label that names an AS, or the project label in another kind, does not build.
func TestProjectLabelRefused(t *testing.T) {
	for _, vantage := range []string{
		"{country: ru, kind: hosting, label: proj-1, asn: 64999}",
		"{country: ru, kind: hosting, label: proj-1, operator: Example Hosting}",
		"{country: ru, kind: mobile, label: proj-1}",
	} {
		root := fixture(t, allEntries)
		os.WriteFile(filepath.Join(root, "measurements/ru/2026-12-05-proj-1.tunnel.yaml"), []byte(`schema: 1
date: 2026-12-05
vantage: `+vantage+`
sessions:
  - entry: ru/spoof
    endpoint: udp://192.0.2.8:53
    engine: dnstt
    ok: true
    minutes: 3
`), 0o644)
		if _, _, err := Build(root); err == nil || !strings.Contains(err.Error(), "project vantage point's label") {
			t.Errorf("%s: %v", vantage, err)
		}
	}
}

// A measurement dated before its label's registration does not count, and the registry may not take a label that
// already has such files: someone could file them early, hoping the label would be given to a real contributor.
func TestSince(t *testing.T) {
	root := fixture(t, allEntries)
	// validation skipped: alice registered only after her file of 2026-12-02
	repo, err := lists.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	a := repo.Vantages["alice"]
	a.Since = "2026-12-03"
	repo.Vantages["alice"] = a
	meas, _, err := measurements(repo, root)
	if err != nil {
		t.Fatal(err)
	}
	if ms := meas["ru/outside-one"]; len(ms) != 0 {
		t.Errorf("a measurement before its label's since counted: %+v", ms)
	}
	// and nrcheck validate refuses such a registry
	reg, _ := os.ReadFile(filepath.Join(root, "data", "vantages.yaml"))
	late := strings.Replace(string(reg), "label: alice, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 3002, since: 2026-12-01",
		"label: alice, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 3002, since: 2026-12-03", 1)
	if late == string(reg) {
		t.Fatal("the fixture's alice line changed")
	}
	os.WriteFile(filepath.Join(root, "data", "vantages.yaml"), []byte(late), 0o644)
	if _, _, err := Build(root); err == nil || !strings.Contains(err.Error(), "register a fresh label") {
		t.Errorf("a registry entry over an existing label: %v", err)
	}
}

// The build takes a file's date and label from its name and its country from its directory, as the authorship check
// does. A file that says otherwise inside is refused by validate, and not counted where validation was skipped.
func TestNameNotContent(t *testing.T) {
	for name, file := range map[string]string{
		// named for an unregistered label, claiming alice inside
		"label": "measurements/ru/2026-12-03-eve.tunnel.yaml|{country: ru, kind: mobile, label: alice, asn: 64501}|2026-12-03",
		// alice's name, another date inside
		"date": "measurements/ru/2026-12-03-alice.tunnel.yaml|{country: ru, kind: mobile, label: alice, asn: 64501}|2026-12-04",
		// alice's name, in kz's directory, ru inside
		"country": "measurements/kz/2026-12-03-alice.tunnel.yaml|{country: ru, kind: mobile, label: alice, asn: 64501}|2026-12-03",
	} {
		t.Run(name, func(t *testing.T) {
			root := fixture(t, allEntries)
			parts := strings.Split(file, "|")
			os.WriteFile(filepath.Join(root, parts[0]), []byte("schema: 1\ndate: "+parts[2]+"\nvantage: "+parts[1]+
				"\nsessions:\n  - {entry: ru/unregistered, endpoint: \"udp://192.0.2.11:53\", engine: dnstt, ok: true, minutes: 3}\n"), 0o644)
			if _, _, err := Build(root); err == nil {
				t.Error("validate took a file whose name and content differ")
			}
			repo, err := lists.Load(root)
			if err != nil {
				t.Fatal(err)
			}
			meas, warns, err := measurements(repo, root)
			if err != nil {
				t.Fatal(err)
			}
			// ru/unregistered has alice's OK session of 2026-12-02 only
			if ms := meas["ru/unregistered"]; len(ms) != 1 || ms[0].Date != "2026-12-02" {
				t.Errorf("the mismatched file counted: %+v", ms)
			}
			if len(warns) != 1 || !strings.Contains(warns[0], "not its name's") {
				t.Errorf("warnings %q", warns)
			}
		})
	}
}
