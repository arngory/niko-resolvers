package lists

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodEntry = `
  - id: good
    operator: Example
    asn: [64500]
    country: ru
    endpoints:
      - udp: 192.0.2.53
      - tcp: 192.0.2.53:5353
      - tls: dot.example.test
        ip: 192.0.2.54
      - tls: 192.0.2.55
        sni: dot.example.test
      - https: https://doh.example.test/dns-query
    access: public
    filtering: none
    tier: isp
    sources:
      - url: https://example.test/page
        kind: operator-doc
        date: 2026-11
        checked: 2026-12-01
`

const goodDraft = `
  - id: d-198-51-100-1
    address: "198.51.100.1"
    asn: 64501
    as_org: Example Hosting
    class: hosting
    evidence:
      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}
      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING, date: 2026-12-05}
    status: draft
    source:
      type: scanner
      name: wirewiki
      url: https://www.wirewiki.com/dns-servers/ru
      seen: 2026-12-05
`

const kinds = `
- asn: 64501
  name: Example Hosting
  kind: hosting
- asn: 64502
  name: Example Broadband
  kind: isp
  peeringdb: Cable/DSL/ISP
- asn: 64503
  name: Example State
  kind: unknown
  state: true
`

// writeRepo makes a checkout with the given ru list body and ru drafts, the other lists minimal.
func writeRepo(t *testing.T, ru, drafts string) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, s string) {
		p := filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("data/as-kinds.yaml", kinds)
	for _, cc := range Countries {
		if cc != "ru" {
			write("countries/"+cc+"/resolvers.yaml", "country: "+cc+"\nupdated: 2026-12-05\nnotes: none yet\nresolvers: []\n")
		}
	}
	write("global/resolvers.yaml", "country: global\nupdated: 2026-12-05\nnotes: none yet\nresolvers: []\n")
	write("countries/ru/resolvers.yaml", "country: ru\nupdated: 2026-12-05\nresolvers:"+ru)
	if drafts != "" {
		write("countries/ru/draft-scanned.yaml", "country: ru\nstatus: draft\nresolvers:"+drafts)
	}
	return root
}

func TestGood(t *testing.T) {
	r, err := Load(writeRepo(t, goodEntry, goodDraft))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Find("ru", "good"); !ok {
		t.Error("the entry is not found")
	}
	if _, ok := r.FindDraft("ru", "d-198-51-100-1"); !ok {
		t.Error("the draft is not found")
	}
}

func TestBadEntries(t *testing.T) {
	for _, tc := range []struct{ name, from, to, want string }{
		{"unknown field", "    access: public", "    access: public\n    rating: 5", "field rating not found"},
		{"no sources", `    sources:
      - url: https://example.test/page
        kind: operator-doc
        date: 2026-11
        checked: 2026-12-01
`, "    sources: []\n", "no sources"},
		{"bad access", "access: public", "access: everyone", "access"},
		{"bad filtering", "filtering: none", "filtering: some", "filtering"},
		{"no tier", "    tier: isp\n", "", "tier"},
		{"bad tier", "tier: isp", "tier: local", "tier"},
		{"global tier in a country", "tier: isp", "tier: global", "exactly when it is in global"},
		{"bad source kind", "kind: operator-doc", "kind: rumour", "kind"},
		{"source date in the future", "checked: 2026-12-01", "checked: 2099-01-01", "future"},
		{"source not a URL", "url: https://example.test/page", "url: a friend", "not a web address"},
		{"bad id", "id: good", "id: Good_One", "id must match"},
		{"subnet", "udp: 192.0.2.53", "udp: 192.0.2.0/24", "no subnet"},
		{"range", "udp: 192.0.2.53", "udp: 192.0.2.53-192.0.2.60", "no subnet, range"},
		{"host name for udp", "udp: 192.0.2.53", "udp: dns.example.test", "not an IP address"},
		{"loopback", "udp: 192.0.2.53", "udp: 127.0.0.1", "not a resolver's address"},
		{"private, public access", "udp: 192.0.2.53", "udp: 10.1.2.3", "private"},
		{"two transports", "      - udp: 192.0.2.53", "      - udp: 192.0.2.53\n        tcp: 192.0.2.53", "exactly one"},
		{"http DoH", "https: https://doh.example.test/dns-query", "https: http://doh.example.test/dns-query", "https://"},
		{"sni with a name", "        ip: 192.0.2.54", "        ip: 192.0.2.54\n        sni: other.example.test", "sni is for tls given as an address"},
		{"no endpoints", `    endpoints:
      - udp: 192.0.2.53
      - tcp: 192.0.2.53:5353
      - tls: dot.example.test
        ip: 192.0.2.54
      - tls: 192.0.2.55
        sni: dot.example.test
      - https: https://doh.example.test/dns-query
`, "    endpoints: []\n", "no endpoints"},
		{"bad country", "country: ru\n    endpoints", "country: RUS\n    endpoints", "two lower-case"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(goodEntry, tc.from) {
				t.Fatalf("%q is not in the good entry", tc.from)
			}
			_, err := Load(writeRepo(t, strings.Replace(goodEntry, tc.from, tc.to, 1), ""))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBadDrafts(t *testing.T) {
	for _, tc := range []struct{ name, from, to, want string }{
		{"cpe", "class: hosting", "class: cpe", "never listed"},
		{"no class", "class: hosting", "class: router", "a draft is one of"},
		{"state", "asn: 64501\n    as_org: Example Hosting", "asn: 64503\n    as_org: Example State", "state body"},
		{"no evidence", "    evidence:\n      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}\n      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING, date: 2026-12-05}\n", "", "needs evidence"},
		{"evidence source", "source: as-kinds", "source: rumour", "source"},
		{"evidence date", "date: 2026-12-05}\n      - {source: ripe-db", "date: 2026-13-05}\n      - {source: ripe-db", "date"},
		{"evidence empty", "value: hosting,", "value: '',", "both needed"},
		{"a person's name", "value: EXAMPLE-HOSTING", "value: Ivan Petrovich Sidorov", "natural person"},
		{"a person's name in Russian", "value: EXAMPLE-HOSTING", "value: Сидоров Пётр Иванович", "natural person"},
		{"the old kind", "class: hosting", "class: hosting\n    kind: hosting", "field kind not found"},
		{"not a draft", "    status: draft", "    status: curated", "status must be draft"},
		{"no scanner", "type: scanner", "type: friend", "source.type"},
		{"subnet", `address: "198.51.100.1"`, `address: "198.51.100.0/24"`, "no subnet"},
		{"port", `address: "198.51.100.1"`, `address: "198.51.100.1:53"`, "bare address"},
		{"id", "id: d-198-51-100-1", "id: x-198-51-100-1", "start with d-"},
		{"commit", "seen: 2026-12-05", "commit: main\n      seen: 2026-12-05", "full commit hash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(goodDraft, tc.from) {
				t.Fatalf("%q is not in the good draft", tc.from)
			}
			_, err := Load(writeRepo(t, goodEntry, strings.Replace(goodDraft, tc.from, tc.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCrossChecks(t *testing.T) {
	// one address in two places
	dup := strings.Replace(goodDraft, "198.51.100.1", "192.0.2.53", 1)
	if _, err := Load(writeRepo(t, goodEntry, dup)); err == nil || !strings.Contains(err.Error(), "is in") {
		t.Errorf("an address in a list and a draft passed: %v", err)
	}
	// an excluded item with an address
	ex := goodEntry + "excluded:\n  - name: a scanned one\n    reason: found at 198.51.100.7\n"
	if _, err := Load(writeRepo(t, ex, "")); err == nil || !strings.Contains(err.Error(), "never carries an address") {
		t.Errorf("an address in excluded passed: %v", err)
	}
	// also naming nothing
	also := "\n  []\nalso: [global/nothing]\n"
	if _, err := Load(writeRepo(t, also, "")); err == nil || !strings.Contains(err.Error(), "no such entry") {
		t.Errorf("a dangling also passed: %v", err)
	}
}

func TestFindAddrs(t *testing.T) {
	for s, want := range map[string]int{
		"found at 198.51.100.7:53":         1,
		"subnet 203.0.113.0/24":            1,
		"v6 2001:db8::1 and [2001:db8::2]": 2,
		"at 12:30, version 1.2.3":          0,
		"AS64500 and 2026-12-05":           0,
	} {
		if got := FindAddrs(s); len(got) != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

// The repository's own lists pass.
func TestRepositoryLists(t *testing.T) {
	if _, err := Load("../.."); err != nil {
		t.Fatal(err)
	}
}

func TestVantages(t *testing.T) {
	for body, want := range map[string]string{
		"- label: proj-1\n  country: ru\n  kind: hosting\n  contributor: project\n  github: the-owner\n  github_id: 1000\n  since: 2026-12-01\n":                         "",
		"- label: alice-1\n  country: ru\n  kind: mobile\n  contributor: alice\n  github: alice-gh\n  github_id: 2001\n  since: 2026-12-01\n  asn: 64500\n":              "",
		"- label: proj-1\n  country: ru\n  kind: hosting\n  contributor: project\n  github: the-owner\n  github_id: 1000\n  since: 2026-12-01\n  asn: 64500\n":           "no asn",
		"- label: alice-1\n  country: ru\n  kind: mobile\n  contributor: alice\n  github: alice-gh\n  github_id: 2001\n  since: 2026-12-01\n":                            "needs its asn",
		"- label: alice-1\n  country: ru\n  kind: mobile\n  asn: 64500\n":                                                                                                "contributor",
		"- label: proj-1\n  country: ru\n  kind: satellite\n  contributor: project\n  github: the-owner\n  github_id: 1000\n  since: 2026-12-01\n":                       "kind",
		"- label: Proj 1\n  country: ru\n  kind: hosting\n  contributor: project\n  github: the-owner\n  github_id: 1000\n  since: 2026-12-01\n":                         "label",
		"- label: proj-1\n  country: ru\n  kind: hosting\n  contributor: project\n  github: the-owner\n  github_id: 1000\n  since: 2026-12-01\n  note: at 203.0.113.1\n": "no address",
	} {
		root := writeRepo(t, goodEntry, "")
		os.WriteFile(filepath.Join(root, "data", "vantages.yaml"), []byte(body), 0o644)
		_, err := Load(root)
		switch {
		case want == "" && err != nil:
			t.Errorf("%q: %v", body, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%q: err %v, want %q", body, err, want)
		}
	}
}

// An AS table line may carry PeeringDB's info type, and never a kind that drops addresses.
func TestASKinds(t *testing.T) {
	for want, kinds := range map[string]string{
		"residential-or-cpe": "- {asn: 64502, name: X, kind: residential-or-cpe}\n",
		"peeringdb":          "- {asn: 64502, name: X, kind: isp, peeringdb: Fiber}\n",
	} {
		root := writeRepo(t, goodEntry, "")
		os.WriteFile(filepath.Join(root, "data", "as-kinds.yaml"), []byte(kinds), 0o644)
		if _, err := Load(root); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v", want, err)
		}
	}
}

// A draft in an access provider's AS is listed when nothing says it is a natural person's line.
func TestDraftInISP(t *testing.T) {
	d := strings.Replace(goodDraft, "asn: 64501\n    as_org: Example Hosting", "asn: 64502\n    as_org: Example Broadband", 1)
	d = strings.Replace(d, "class: hosting", "class: unknown", 1)
	if _, err := Load(writeRepo(t, goodEntry, d)); err != nil {
		t.Fatal(err)
	}
}
