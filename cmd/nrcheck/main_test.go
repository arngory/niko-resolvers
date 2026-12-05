package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// planOf runs check's flags and plan, with no network, over the repository's lists.
func planOf(t *testing.T, extra ...string) (int, error) {
	t.Helper()
	args := append([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "mobile", "-vantage-label", "test",
		"-o", filepath.Join(t.TempDir(), "run.jsonl")}, extra...)
	o, err := checkFlags(args)
	if err != nil {
		return 0, err
	}
	cfg, _, err := plan(o, time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC))
	return len(cfg.Targets), err
}

func TestPlanRefuses(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), 0o600)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-addr", "192.0.2.0/24"}, "no subnet"},
		{[]string{"-addr", "192.0.2.1-192.0.2.9"}, "no subnet, range"},
		{[]string{"-addr", "dns.example.test"}, "not an IP address"},
		{[]string{"-addr", "127.0.0.1"}, "not a resolver's address"},
		{[]string{"-addr", "192.0.2.1", "-addr", "192.0.2.2", "-addr", "192.0.2.3", "-addr", "192.0.2.4", "-addr", "192.0.2.5"}, "not a scanner"},
		{[]string{"-gap", "500ms"}, "at least 1s"},
		{[]string{"-per-endpoint", "20"}, "1 to 12"},
		{[]string{"-interval", "5s"}, "at least 30s"},
		{[]string{"-include-draft"}, "only the drafts named by -id"},
		{[]string{"-id", "d-91-240-86-14"}, "need -include-draft"},
		{[]string{"-id", "nope"}, "no such entry"},
		{[]string{"-probe-key-file", key}, "needs -zone"},
		{[]string{"-transport", "doq"}, "not one of"},
		{[]string{"-vantage-operator", "my box 203.0.113.9"}, "no address"},
		{[]string{"-exit", "full"}, "ip, asn or none"},
		{[]string{"192.0.2.1"}, "unexpected arguments"},
	} {
		if _, err := planOf(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err %v, want %q", tc.args, err, tc.want)
		}
	}
	bad := []string{"-root", "../..", "-country", "ru", "-vantage-kind", "mobile", "-vantage-label", "Not A Label"}
	if o, err := checkFlags(bad); err == nil {
		if _, _, err := plan(o, time.Now()); err == nil {
			t.Error("a bad label passed")
		}
	}
}

func TestPlanTakes(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"-addr", "192.0.2.1"}, 1},                      // -addr alone: that address only
		{[]string{"-addr", "10.0.0.1:5353", "-id", "nsdi"}, 2},   // a private address is taken, with an entry
		{[]string{"-id", "nsdi,google"}, 2},                      // across the country's list and global
		{[]string{"-include-draft", "-id", "d-91-240-86-14"}, 1}, // a draft by its id
		{[]string{"-no-global", "-transport", "doh", "-id", "yandex-basic"}, 1},
		{[]string{"-zone", "t.example.test", "-probe-key-file", key, "-id", "nsdi"}, 1},
		{[]string{"-gap", "2s", "-per-endpoint", "5", "-interval", "1m", "-id", "nsdi"}, 1}, // slower is fine
	} {
		n, err := planOf(t, tc.args...)
		if err != nil || n != tc.want {
			t.Errorf("%v: %d targets, %v; want %d", tc.args, n, err, tc.want)
		}
	}
	// no -id: the country's list and global, never the drafts
	n, err := planOf(t)
	if err != nil || n < 10 {
		t.Errorf("the whole list: %d targets, %v", n, err)
	}
}

func TestPlanKeepsKeyAndZoneOutOfHeader(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	raw := make([]byte, 32)
	raw[5] = 9
	enc := base64.RawURLEncoding.EncodeToString(raw)
	os.WriteFile(key, []byte(enc), 0o600)
	o, _ := checkFlags([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "wired", "-vantage-label", "x",
		"-zone", "t.secret.test", "-probe-key-file", key, "-id", "nsdi", "-o", filepath.Join(t.TempDir(), "r.jsonl")})
	cfg, _, err := plan(o, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Header
	if !h.Options.Zone || !h.Options.Probe {
		t.Error("the header does not say a zone and a probe were used")
	}
	s := strings.Join([]string{h.Vantage.Operator, h.Vantage.Label, h.Options.Liveness}, " ")
	if strings.Contains(s, "secret") || strings.Contains(s, enc) {
		t.Error("the zone or the key is in the header")
	}
}

func TestOutputExists(t *testing.T) {
	out := filepath.Join(t.TempDir(), "run.jsonl")
	os.WriteFile(out, nil, 0o644)
	o, _ := checkFlags([]string{"-root", "../..", "-country", "ru", "-vantage-kind", "wired", "-vantage-label", "x", "-o", out})
	if _, _, err := plan(o, time.Now()); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("an existing file is not kept: %v", err)
	}
}

func TestAuthorship(t *testing.T) {
	reg := filepath.Join(t.TempDir(), "vantages.yaml")
	os.WriteFile(reg, []byte(`
- {label: proj-1, country: ru, kind: hosting, contributor: project, github: the-owner, github_id: 1000, since: 2026-12-01}
- {label: alice-mts, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 2001, asn: 64501, since: 2026-12-01}
`), 0o644)
	tree := t.TempDir()
	os.MkdirAll(filepath.Join(tree, "measurements", "ru"), 0o755)
	run := func(author int64, files ...string) error {
		args := append([]string{"-base", reg, "-head-registry", reg, "-base-tree", tree, "-author-id", fmt.Sprint(author),
			"-owner-id", "1000", "--"}, files...)
		return cmdAuthorship(args, io.Discard)
	}
	for _, tc := range []struct {
		name   string
		author int64
		files  []string
		ok     bool
	}{
		{"wrong author, registered label", 666, []string{"measurements/ru/2026-12-05-alice-mts.tunnel.yaml"}, false},
		{"wrong author, a run's summary", 666, []string{"measurements/ru/2026-12-05-alice-mts.md"}, false},
		{"wrong author, project label", 2001, []string{"measurements/ru/2026-12-05-proj-1.jsonl"}, false},
		// whoever took the login alice-gh after a rename has another id
		{"the login's new holder", 2002, []string{"measurements/ru/2026-12-05-alice-mts.jsonl"}, false},
		{"right author", 2001, []string{"measurements/ru/2026-12-05-alice-mts.jsonl", "measurements/ru/2026-12-05-alice-mts.md"}, true},
		{"the owner, project label", 1000, []string{"measurements/kz/2026-12-05-proj-1.tunnel.yaml"}, true},
		{"unregistered label, anyone", 666, []string{"measurements/ru/2026-12-05-eve.tunnel.yaml", "countries/ru/resolvers.yaml"}, true},
		{"registry by a non-owner", 2001, []string{"data/vantages.yaml"}, false},
		{"registry by the owner", 1000, []string{"data/vantages.yaml"}, true},
		{"a path written otherwise", 666, []string{"./measurements/ru/../ru/2026-12-05-alice-mts.jsonl"}, false},
	} {
		if err := run(tc.author, tc.files...); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// a file named like a flag after -- is a file, not a flag
	if err := run(666, "-author-id=2001", "measurements/ru/2026-12-05-alice-mts.jsonl"); err == nil {
		t.Error("a file named like a flag changed the author")
	}
	// an empty base registry: nothing is registered
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(empty, nil, 0o644)
	if err := cmdAuthorship([]string{"-base", empty, "-head-registry", empty, "-base-tree", tree, "-author-id", "5",
		"-owner-id", "6", "--", "measurements/ru/2026-12-05-alice-mts.jsonl"}, io.Discard); err != nil {
		t.Errorf("empty registry: %v", err)
	}
}

// A label is registered fresh, and a registered one is never rebound.
func TestRegistration(t *testing.T) {
	dir := t.TempDir()
	put := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	const alice = "- {label: alice-mts, country: ru, kind: mobile, contributor: alice, github: alice-gh, github_id: 2001, asn: 64501, since: 2026-12-01}\n"
	base := put("base.yaml", alice)
	tree := filepath.Join(dir, "tree")
	// a squatter's file under a label nobody registered yet, dated after the since it will be given
	put("tree/measurements/kz/2026-12-20-squat.tunnel.yaml", "anything")
	check := func(head string, files ...string) error {
		args := append([]string{"-base", base, "-head-registry", put("head.yaml", head), "-base-tree", tree,
			"-author-id", "1000", "-owner-id", "1000", "--", "data/vantages.yaml"}, files...)
		return cmdAuthorship(args, io.Discard)
	}
	squat := alice + "- {label: squat, country: kz, kind: mobile, contributor: sq, github: sq-gh, github_id: 3001, asn: 64503, since: 2026-12-05}\n"
	if err := check(squat); err == nil || !strings.Contains(err.Error(), "fresh label") {
		t.Errorf("a new label with a file in the base: %v", err)
	}
	fresh := alice + "- {label: fresh, country: kz, kind: mobile, contributor: fr, github: fr-gh, github_id: 3002, asn: 64503, since: 2026-12-05}\n"
	if err := check(fresh, "measurements/kz/2026-12-05-fresh.tunnel.yaml"); err != nil {
		t.Errorf("a new label with no file in the base (and the owner's first file under it): %v", err)
	}
	if err := check(strings.Replace(alice, "github_id: 2001", "github_id: 2002", 1)); err == nil || !strings.Contains(err.Error(), "keeps its github_id") {
		t.Errorf("rebinding a label's github_id: %v", err)
	}
	if err := check(strings.Replace(alice, "since: 2026-12-01", "since: 2026-11-01", 1)); err == nil || !strings.Contains(err.Error(), "keeps its github_id and since") {
		t.Errorf("moving a label's since: %v", err)
	}
	if err := check(""); err != nil {
		t.Errorf("removing a label: %v", err)
	}
}
