package validate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
)

func goodRun() *record.Run {
	yes := true
	return &record.Run{
		Header: record.Header{Type: "run", Schema: 1, Tool: "nrcheck", ToolVersion: "0.1.0", Date: "2026-12-05",
			Started: "2026-12-05T10:00Z",
			Vantage: record.Vantage{Country: "ru", Kind: "mobile", Label: "test-msk", Operator: "Example", ASN: 64500},
			Options: record.Options{Transports: []string{"udp"}, Liveness: "example.com", ExitDetail: "ip", GapMs: 1000,
				PerEndpoint: 12, IntervalS: 30, TimeoutMs: 5000, Control: true}},
		Controls: []record.Control{{Type: "control", Check: "opendns-which", Transport: "udp", Status: "ok", Rcode: "NOERROR",
			Intercepted: new(bool), Answer: "r1.example"}},
		Results: []record.Result{
			{Type: "result", List: "ru", ID: "yandex-basic", Transport: "udp", Endpoint: "udp://77.88.8.8:53", Check: "liveness", Status: "ok", Rcode: "NOERROR", RTTMs: 20, Answers: 1},
			{Type: "result", List: "ru", ID: "yandex-basic", Transport: "udp", Endpoint: "udp://77.88.8.8:53", Check: "exit-google", Status: "ok", Rcode: "NOERROR", Exit: "198.51.100.8", ECS: &yes},
			{Type: "result", List: "addr", ID: "addr-1", Transport: "udp", Endpoint: "udp://private", Check: "liveness", Status: "timeout"},
		},
		Endpoints: []record.EndpointEnd{
			{Type: "endpoint", List: "ru", ID: "yandex-basic", Transport: "udp", Endpoint: "udp://77.88.8.8:53", Queries: 2},
			{Type: "endpoint", List: "addr", ID: "addr-1", Transport: "udp", Endpoint: "udp://private", Queries: 1},
		},
		End: &record.End{Type: "end", Finished: "2026-12-05T10:05Z", Queries: 3},
	}
}

func write(t *testing.T, dir, name string, run *record.Run, edit func(string) string) string {
	t.Helper()
	var b bytes.Buffer
	if err := record.Write(&b, run); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	os.WriteFile(path, []byte(edit(b.String())), 0o644)
	os.WriteFile(strings.TrimSuffix(path, ".jsonl")+".md", []byte(record.Summary(run)), 0o644)
	return path
}

func TestMeasurement(t *testing.T) {
	repo, err := lists.Load("../..")
	if err != nil {
		t.Fatal(err)
	}
	same := func(s string) string { return s }
	good := write(t, t.TempDir(), "2026-12-05-test-msk.jsonl", goodRun(), same)
	if err := Measurement(repo, "ru", good); err != nil {
		t.Fatalf("a good run refused: %v", err)
	}
	for _, tc := range []struct {
		name, file string
		run        func(*record.Run)
		edit       func(string) string
		want       string
	}{
		{name: "file name", file: "2026-12-04-test-msk.jsonl", want: "file's name"},
		{name: "country dir", run: func(r *record.Run) { r.Header.Vantage.Country = "kz" }, want: "vantage country"},
		{name: "vantage kind", run: func(r *record.Run) { r.Header.Vantage.Kind = "satellite" }, want: "vantage kind"},
		{name: "address in the operator", run: func(r *record.Run) { r.Header.Vantage.Operator = "home 203.0.113.5" }, want: "an address in \"vantage\""},
		{name: "client subnet", run: func(r *record.Run) { r.Controls[0].Answer = "edns0-client-subnet x" }, want: "client subnet"},
		{name: "private exit", run: func(r *record.Run) { r.Results[1].Exit = "192.168.1.1" }, want: "an address in \"exit\""},
		{name: "unknown entry", run: func(r *record.Run) {
			r.Results[0].ID, r.Results[1].ID, r.Endpoints[0].ID = "nope", "nope", "nope"
		}, want: "no entry ru/nope"},
		{name: "endpoint not the entry's", run: func(r *record.Run) {
			for _, e := range []*string{&r.Results[0].Endpoint, &r.Results[1].Endpoint, &r.Endpoints[0].Endpoint} {
				*e = "udp://198.51.100.99:53"
			}
		}, want: "has no endpoint"},
		{name: "private explicit address written", run: func(r *record.Run) {
			r.Results[2].Endpoint, r.Endpoints[1].Endpoint = "udp://192.168.1.1:53", "udp://192.168.1.1:53"
		}, want: "written as private"},
		{name: "too many queries", run: func(r *record.Run) { r.Endpoints[0].Queries = 13 }, want: "at most 12"},
		{name: "unknown field", edit: func(s string) string {
			return strings.Replace(s, `"check":"liveness"`, `"check":"liveness","client_ip":"x"`, 1)
		}, want: "unknown field"},
		{name: "summary edited", edit: func(s string) string { return s }, want: "summary differs"},
		{name: "cut off", edit: func(s string) string { return s[:strings.LastIndex(strings.TrimSpace(s), "\n")+1] }, want: "no end line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := goodRun()
			if tc.run != nil {
				tc.run(run)
			}
			edit := same
			if tc.edit != nil {
				edit = tc.edit
			}
			file := tc.file
			if file == "" {
				file = "2026-12-05-test-msk.jsonl"
			}
			path := write(t, t.TempDir(), file, run, edit)
			if tc.name == "summary edited" {
				os.WriteFile(strings.TrimSuffix(path, ".jsonl")+".md", []byte("# fine, trust me\n"), 0o644)
			}
			err := Measurement(repo, "ru", path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
}

// The repository as it is passes.
func TestRepository(t *testing.T) {
	if err := Repo("../.."); err != nil {
		t.Fatal(err)
	}
}

const goodTunnel = `schema: 1
date: 2026-12-05
vantage: {country: ru, kind: mobile, label: test-msk, operator: Example, asn: 64500}
sessions:
  - entry: ru/yandex-basic
    endpoint: udp://77.88.8.8:53
    engine: dnstt
    ok: true
    minutes: 10
    rate_qps: 20
    throttled: true
    note: pages loaded; slowed down after a minute
`

func TestTunnel(t *testing.T) {
	repo, err := lists.Load("../..")
	if err != nil {
		t.Fatal(err)
	}
	put := func(dir, name, s string) string {
		path := filepath.Join(dir, name)
		os.WriteFile(path, []byte(s), 0o644)
		return path
	}
	if err := Tunnel(repo, "ru", put(t.TempDir(), "2026-12-05-test-msk.tunnel.yaml", goodTunnel)); err != nil {
		t.Fatalf("a good tunnel file refused: %v", err)
	}
	for _, tc := range []struct{ name, from, to, want string }{
		{"file name", "", "", "file's name"},
		{"unknown field", "    minutes: 10", "    minutes: 10\n    client_ip: x", "field client_ip not found"},
		{"engine", "engine: dnstt", "engine: iodine", "engine is one of"},
		{"no ok", "    ok: true\n", "", "ok is required"},
		{"too fast", "rate_qps: 20", "rate_qps: 51", "at most 50"},
		{"too long", "minutes: 10", "minutes: 16", "minutes 1 to 15"},
		{"throttled with no rate", "    rate_qps: 20\n", "", "throttled needs"},
		{"a draft", "entry: ru/yandex-basic", "entry: ru-draft/d-91-240-86-14", "curated list"},
		{"unknown entry", "entry: ru/yandex-basic", "entry: ru/nope", "no entry ru/nope"},
		{"endpoint not the entry's", "udp://77.88.8.8:53", "udp://198.51.100.9:53", "has no endpoint"},
		{"address in the note", "after a minute", "after a minute from 203.0.113.5", "address in the note"},
		{"address in the vantage", "operator: Example", "operator: home 203.0.113.5", "address in the vantage"},
		{"country dir", "country: ru", "country: kz", "vantage country"},
		{"vantage kind", "kind: mobile", "kind: satellite", "vantage kind"},
		{"future", "date: 2026-12-05", "date: 2099-12-05", "future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "2026-12-05-test-msk.tunnel.yaml"
			if tc.name == "file name" {
				name = "2026-12-04-test-msk.tunnel.yaml"
			} else if !strings.Contains(goodTunnel, tc.from) {
				t.Fatalf("%q is not in the good file", tc.from)
			}
			if tc.name == "future" {
				name = "2099-12-05-test-msk.tunnel.yaml"
			}
			err := Tunnel(repo, "ru", put(t.TempDir(), name, strings.Replace(goodTunnel, tc.from, tc.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
	// under a project label: no AS, no operator, the project's country and kind; in a run and in a tunnel file
	project := *repo
	project.Vantages = map[string]lists.Vantage{"test-msk": {Label: "test-msk", Country: "ru", Kind: "mobile", Contributor: "project"}}
	for _, tc := range []struct{ from, to string }{
		{"operator: Example, asn: 64500", "asn: 64500"},
		{"operator: Example, asn: 64500", "operator: Example"},
		{"kind: mobile, label: test-msk, operator: Example, asn: 64500", "kind: wired, label: test-msk"},
	} {
		path := put(t.TempDir(), "2026-12-05-test-msk.tunnel.yaml", strings.Replace(goodTunnel, tc.from, tc.to, 1))
		if err := Tunnel(&project, "ru", path); err == nil || !strings.Contains(err.Error(), "project vantage point's label") {
			t.Errorf("%s: %v", tc.to, err)
		}
	}
	clean := strings.Replace(goodTunnel, "label: test-msk, operator: Example, asn: 64500", "label: test-msk", 1)
	if err := Tunnel(&project, "ru", put(t.TempDir(), "2026-12-05-test-msk.tunnel.yaml", clean)); err != nil {
		t.Errorf("a project tunnel file without AS refused: %v", err)
	}
	if err := Measurement(&project, "ru", write(t, t.TempDir(), "2026-12-05-test-msk.jsonl", goodRun(), func(s string) string { return s })); err == nil ||
		!strings.Contains(err.Error(), "project vantage point's label") {
		t.Errorf("a project run with an AS and operator: %v", err)
	}

	// the run of the same date and label must have the same vantage
	dir := t.TempDir()
	run := goodRun()
	run.Header.Vantage.ASN = 64999
	write(t, dir, "2026-12-05-test-msk.jsonl", run, func(s string) string { return s })
	if err := Tunnel(repo, "ru", put(dir, "2026-12-05-test-msk.tunnel.yaml", goodTunnel)); err == nil ||
		!strings.Contains(err.Error(), "vantage differs") {
		t.Errorf("a vantage other than its run's: %v", err)
	}
}
