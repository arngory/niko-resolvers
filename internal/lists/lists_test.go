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
- asn: 64504
  name: an individual's AS
  kind: isp
  person: true
- asn: 64505
  name: LTD Darya
  kind: isp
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
		{"CGNAT", "udp: 192.0.2.53", "udp: 100.64.0.1", "private"},
		{"ULA", "udp: 192.0.2.53", "udp: \"[fd00::1]:53\"", "private"},
		{"link-local", "udp: 192.0.2.53", "udp: 169.254.1.1", "not a resolver's address"},
		{"multicast", "udp: 192.0.2.53", "udp: 224.0.0.1", "not a resolver's address"},
		{"unspecified", "udp: 192.0.2.53", "udp: 0.0.0.0", "not a resolver's address"},
		{"private DoT bootstrap", "ip: 192.0.2.54", "ip: 192.168.1.1", "private"},
		{"private DoH address", "https: https://doh.example.test/dns-query", "https: https://10.0.0.1/dns-query", "private"},
		{"loopback DoH address", "https: https://doh.example.test/dns-query", "https: https://127.0.0.1/dns-query", "not a resolver's address"},
		{"DoH userinfo", "https: https://doh.example.test/dns-query", "https: https://user@doh.example.test/dns-query", "https://host"},
		{"DoH query", "https: https://doh.example.test/dns-query", "https: https://x/y@z?", "https://host"},
		{"DoH port 0", "https: https://doh.example.test/dns-query", "https: https://doh.example.test:0/dns-query", "https://host"},
		{"DoH port over 65535", "https: https://doh.example.test/dns-query", "https: https://doh.example.test:65536/dns-query", "port"},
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
		{"cpe with subscriber evidence", "class: hosting\n    evidence:\n      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}\n      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING,", "class: cpe\n    evidence:\n      - {source: ripe-db, field: netname, value: PPPOE-POOL,", "never listed"},
		{"no class", "class: hosting", "class: router", "a draft is one of"},
		{"state", "asn: 64501\n    as_org: Example Hosting", "asn: 64503\n    as_org: Example State", "state body"},
		{"no evidence", "    evidence:\n      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}\n      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING, date: 2026-12-05}\n", "", "needs evidence"},
		{"evidence source", "source: as-kinds", "source: rumour", "source"},
		{"evidence date", "date: 2026-12-05}\n      - {source: ripe-db", "date: 2026-13-05}\n      - {source: ripe-db", "date"},
		{"evidence empty", "value: hosting,", "value: '',", "both needed"},
		{"a person's name", "value: EXAMPLE-HOSTING", "value: Ivan Petrovich Sidorov", "natural person"},
		{"a person's name in Russian", "value: EXAMPLE-HOSTING", "value: Сидоров Пётр Иванович", "natural person"},
		{"the old kind", "class: hosting", "class: hosting\n    kind: hosting", "field kind not found"},
		{"as_org is a name", "as_org: Example Hosting", "as_org: Ivan Petrov", "as_org looks like"},
		{"notes name someone", "    status: draft", "    status: draft\n    notes: Petrov's resolver", "notes look like"},
		{"a person's AS needs the placeholder", "asn: 64501\n    as_org: Example Hosting", "asn: 64504\n    as_org: Example Hosting", "as_org must be"},
		{"a first name in evidence", "value: EXAMPLE-HOSTING", "value: Sergey", "natural person"},
		{"a possessive in evidence", "value: EXAMPLE-HOSTING", "value: Dinkov's clients", "natural person"},
		{"an entrepreneur in a descr", "field: netname, value: EXAMPLE-HOSTING", "field: descr, value: IE Hosting", "natural person"},
		{"a surname in a PTR", "field: netname, value: EXAMPLE-HOSTING", "field: ptr, value: ivanov-home.isp.example", "natural person"},
		{"a subscriber pool", "value: EXAMPLE-HOSTING", "value: xDSL customers", "subscriber pool"},
		{"broadband customers", "value: EXAMPLE-HOSTING", "value: Dynamic IP Pool for broadband customers", "subscriber pool"},
		{"home users", "value: EXAMPLE-HOSTING", "value: home users of the town", "subscriber pool"},
		{"абонент", "value: EXAMPLE-HOSTING", "value: пул абонентов", "subscriber pool"},
		{"pool evidence with class unknown", "class: hosting\n    evidence:\n      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}\n      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING,", "class: unknown\n    evidence:\n      - {source: ripe-db, field: netname, value: PPPOE-POOL,", "class is subscriber"},
		{"subscriber needs evidence", "    evidence:\n      - {source: as-kinds, field: kind, value: hosting, date: 2026-12-05}\n      - {source: ripe-db, field: netname, value: EXAMPLE-HOSTING, date: 2026-12-05}\n", "", "needs evidence"},
		{"private person as evidence of a listed draft", "value: EXAMPLE-HOSTING", "value: \"registry: assigned to a private person\"", "subscriber pool"},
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
		"residential-or-cpe":        "- {asn: 64502, name: X, kind: residential-or-cpe}\n",
		"peeringdb":                 "- {asn: 64502, name: X, kind: isp, peeringdb: Fiber}\n",
		"person: true, so the name": "- {asn: 64502, name: X, kind: isp, person: true}\n",
		"natural person's":          "- {asn: 64502, name: Ivan Petrov, kind: isp}\n",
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

// A stronger named fact lets a draft carry a subscriber-pool word; a company's name that is a first name is not a person.
func TestDraftAllowed(t *testing.T) {
	resolver := `
  - id: d-198-51-100-2
    address: "198.51.100.2"
    asn: 64501
    as_org: LTD Darya
    class: isp-resolver
    evidence:
      - {source: ipinfo, field: ptr, value: ns1.example.test, date: 2026-12-05}
      - {source: ripe-db, field: descr, value: Dynamic IP Pool for broadband customers, date: 2026-12-05}
    status: draft
    source: {type: scanner, name: x, url: "https://example.test/x", seen: 2026-12-05}
  - id: d-198-51-100-3
    address: "198.51.100.3"
    asn: 64504
    as_org: an individual's AS
    class: business
    evidence:
      - {source: ripe-db, field: netname, value: FTTB-Moscow-Legal-POOL-NET, date: 2026-12-05}
      - {source: ripe-db, field: descr, value: "registry: assigned to an individual entrepreneur", date: 2026-12-05}
      - {source: ipinfo, field: ptr, value: "ptr: names a person (redacted)", date: 2026-12-05}
    status: draft
    source: {type: scanner, name: x, url: "https://example.test/x", seen: 2026-12-05}
`
	if _, err := Load(writeRepo(t, goodEntry, resolver)); err != nil {
		t.Fatal(err)
	}
	// without the PTR or the business word the same descr is refused
	bad := strings.Replace(resolver, "      - {source: ipinfo, field: ptr, value: ns1.example.test, date: 2026-12-05}\n", "", 1)
	if _, err := Load(writeRepo(t, goodEntry, bad)); err == nil || !strings.Contains(err.Error(), "subscriber pool") {
		t.Fatalf("err %v", err)
	}
}

// Class subscriber is the one class that carries pool evidence without a stronger fact, the person placeholder too;
// the same evidence under class unknown or hosting is refused.
func TestDraftSubscriber(t *testing.T) {
	for _, ev := range []string{"PPPOE-POOL", "xDSL customers", "\"registry: assigned to a private person\""} {
		d := strings.Replace(strings.Replace(goodDraft, "class: hosting", "class: subscriber", 1), "value: EXAMPLE-HOSTING", "value: "+ev, 1)
		if _, err := Load(writeRepo(t, goodEntry, d)); err != nil {
			t.Errorf("subscriber with %s: %v", ev, err)
		}
		for _, cls := range []string{"unknown", "hosting"} {
			d := strings.Replace(strings.Replace(goodDraft, "class: hosting", "class: "+cls, 1), "value: EXAMPLE-HOSTING", "value: "+ev, 1)
			if _, err := Load(writeRepo(t, goodEntry, d)); err == nil || !strings.Contains(err.Error(), "class is subscriber") {
				t.Errorf("%s with %s: err %v", cls, ev, err)
			}
		}
	}
}

func TestLooksLikePerson(t *testing.T) {
	for _, tc := range []struct {
		field, text string
		want        bool
	}{
		{"descr", "Ivanov Ivan Ivanovich", true},
		{"descr", "Сидоров Пётр Иванович", true},
		{"descr", "Sergey", true},
		{"descr", "LTD Darya", false},
		{"descr", "Petrov's PPPoE clients", true},
		{"netname", "IPZARIPOVAEV", true},
		{"descr", "PE Something", true},
		{"descr", "ИП Что-то", true},
		{"ptr", "ivanov-home.isp.example", true},
		{"ptr", "ip-146.94.67.185.in-addr.arpa", false},
		{"ptr", "pppoe-109.234.12.165.gaztelecom.ru", false},
		{"ptr", "ns1.example.test", false},
		{"descr", privatePerson, false},
		{"descr", "JSC Rostelecom, Penza branch", false},
	} {
		if got := LooksLikePerson(tc.field, tc.text); got != tc.want {
			t.Errorf("LooksLikePerson(%s, %q) = %v", tc.field, tc.text, got)
		}
	}
}

func TestParseDoHURL(t *testing.T) {
	for _, tc := range []struct {
		url, host string
		port      int
	}{
		{"https://dns.example.test/dns-query", "dns.example.test", 0},
		{"https://dns.example.test", "dns.example.test", 0},
		{"https://dns.example.test:8443/dns-query", "dns.example.test", 8443},
		{"https://203.0.113.1/dns-query", "203.0.113.1", 0},
		{"https://[2001:db8::1]:65535/a/b", "2001:db8::1", 65535},
	} {
		host, port, err := ParseDoHURL(tc.url)
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("%s: %q %d %v", tc.url, host, port, err)
		}
	}
	for _, u := range []string{
		"http://dns.example.test/", "https://", "https:///x", "https://x/y@z?", "https://u:p@dns.example.test/",
		"https://dns.example.test/#f", "https://dns.example.test/?dns=x", "https://dns.example.test:/x",
		"https://dns.example.test:0/", "https://dns.example.test:65536/", "https://dns.example.test:08/",
		"https://dns.example.test\\@evil.test/", "https://dns_example.test/", "https://-a.example.test/",
		"https://1.2.3.256/", "https://[::ffff:192.0.2.1]/", "https://[2001:db8::1%25eth0]/", "https://::1/",
		"https://dns.example.test/a b", "HTTPS://dns.example.test/", " https://dns.example.test/",
	} {
		if _, _, err := ParseDoHURL(u); err == nil {
			t.Errorf("%q: not refused", u)
		}
	}
}

func TestSubscriberIndicator(t *testing.T) {
	for text, want := range map[string]bool{
		"pppoe-1.example": true, "ADSL": true, "xDSL dynamic pools": true, "DHCP": true, "broadband customers": true,
		"FTTB pool": true, "ftth": true, "Abonent pool": true, "пул абонентов": true, "home users": true, "private person": true,
		"FTTBEE-STATIC": false, "DSLAMS": false, "Yandex enterprise network": false, "UZTELECOM": false,
	} {
		if got := SubscriberIndicator(text); got != want {
			t.Errorf("SubscriberIndicator(%q) = %v", text, got)
		}
	}
}

func TestIsHostname(t *testing.T) {
	for s, want := range map[string]bool{
		"dns.example.test": true, "localhost": true, "a-b.c1": true, "xn--e1afmkfd.test": true,
		"": false, "-a.test": false, "a-.test": false, "a_b.test": false, "1.2.3.4": false, "a..b": false,
		strings.Repeat("a", 64) + ".test": false, strings.Repeat("a.", 127) + "a": false,
	} {
		if IsHostname(s) != want {
			t.Errorf("%q: %v", s, !want)
		}
	}
}
