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
    kind: hosting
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
  kind: residential-or-cpe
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
		{"residential", "asn: 64501\n    as_org: Example Hosting\n    kind: hosting", "asn: 64502\n    as_org: Example Broadband\n    kind: residential-or-cpe", "residential-or-cpe stays out"},
		{"state", "asn: 64501\n    as_org: Example Hosting\n    kind: hosting", "asn: 64503\n    as_org: Example State\n    kind: unknown", "state body"},
		{"kind against the table", "kind: hosting", "kind: isp-infra", "data/as-kinds.yaml says"},
		{"AS not in the table", "asn: 64501", "asn: 64599", "is not in data/as-kinds.yaml"},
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
