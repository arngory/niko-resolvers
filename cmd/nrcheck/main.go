// nrcheck checks resolvers of the niko-resolvers lists from where it runs, slowly, and writes the results in a form
// that can be sent by pull request; it also summarizes and validates them. README.md says what it does and what it
// does not.
//
//	nrcheck check -country ru -vantage-kind mobile -vantage-label mts-msk [-vantage-operator MTS] [-vantage-asn 8359]
//	    [-id a,b] [-transport udp,tcp,dot,doh] [-addr 192.0.2.1[:53]]... [-no-global] [-include-draft -id d-…]
//	    [-zone t.example.com [-probe-key-file key.txt]] [-asn-db dbip-asn-lite.mmdb] [-exit ip|asn|none] [-o file]
//	nrcheck list -country ru [-include-draft]
//	nrcheck summarize [-o file.md] run.jsonl
//	nrcheck validate
//	nrcheck build -o DIR -epoch E -version N -built UNIX
//	nrcheck authorship -base VANTAGES.yaml -head-registry VANTAGES.yaml -base-tree DIR -author-id ID -owner-id ID
//	    -- CHANGED-FILE...
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/arngory/niko-resolvers/internal/check"
	"github.com/arngory/niko-resolvers/internal/dnsprobe"
	"github.com/arngory/niko-resolvers/internal/lists"
	"github.com/arngory/niko-resolvers/internal/record"
	"github.com/arngory/niko-resolvers/internal/release"
	"github.com/arngory/niko-resolvers/internal/validate"
)

const version = "0.1.0"

// the most addresses -addr takes in one run: a few of one's own network, not a list
const maxExplicit = 4

const defaultLiveness = "example.com"

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "check":
		err = cmdCheck(os.Args[2:], os.Stderr)
	case "list":
		err = cmdList(os.Args[2:], os.Stdout)
	case "summarize":
		err = cmdSummarize(os.Args[2:])
	case "validate":
		err = cmdValidate(os.Args[2:], os.Stdout)
	case "build":
		err = cmdBuild(os.Args[2:], os.Stdout)
	case "authorship":
		err = cmdAuthorship(os.Args[2:], os.Stdout)
	case "version":
		fmt.Println("nrcheck", version)
	case "help", "-h", "-help", "--help":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nrcheck:", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  nrcheck check -country CC -vantage-kind hosting|mobile|wired -vantage-label LABEL [options]
  nrcheck list -country CC [-include-draft]
  nrcheck summarize [-o FILE.md] RUN.jsonl
  nrcheck validate
  nrcheck build -o DIR -epoch E -version N -built UNIX
  nrcheck authorship -base VANTAGES.yaml -head-registry VANTAGES.yaml -base-tree DIR -author-id ID -owner-id ID -- FILE...
  nrcheck version
Run "nrcheck check -h" for the options of check. README.md has the rest.
`)
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

// checkOpts is what check's flags say, before anything runs.
type checkOpts struct {
	root, country, ids, transports       string
	addrs                                multi
	noGlobal, includeDraft, noControl    bool
	kind, label, operator                string
	asn                                  int
	zone, keyFile, asnDB, liveness, exit string
	out                                  string
	gap, interval, timeout               time.Duration
	perEndpoint                          int
}

func checkFlags(args []string) (*checkOpts, error) {
	o := &checkOpts{}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.StringVar(&o.root, "root", ".", "the checkout of niko-resolvers")
	fs.StringVar(&o.country, "country", "", "the country you check from (lists and the results' directory)")
	fs.StringVar(&o.ids, "id", "", "only these entries, by id, comma-separated")
	fs.StringVar(&o.transports, "transport", "udp,tcp,dot,doh", "transports to check, comma-separated")
	fs.Var(&o.addrs, "addr", "one resolver address[:port] to check over udp and tcp (repeatable, at most 4); no names, ranges or subnets")
	fs.BoolVar(&o.noGlobal, "no-global", false, "leave out global/resolvers.yaml")
	fs.BoolVar(&o.includeDraft, "include-draft", false, "also the draft entries named by -id (README «Draft lists»)")
	fs.BoolVar(&o.noControl, "no-control", false, "skip the port-53 interception controls")
	fs.StringVar(&o.kind, "vantage-kind", "", "hosting, mobile or wired")
	fs.StringVar(&o.label, "vantage-label", "", "a short label of your vantage point, a-z 0-9 -, part of the file name")
	fs.StringVar(&o.operator, "vantage-operator", "", "your network's operator, optional")
	fs.IntVar(&o.asn, "vantage-asn", 0, "your network's AS number, optional")
	fs.StringVar(&o.zone, "zone", "", "a zone you run (a dnstt or slipstream zone) for tunnel-shaped names; never written to the results")
	fs.StringVar(&o.keyFile, "probe-key-file", "", "a file holding the zone's dnsprobe key (base64url); never written to the results")
	fs.StringVar(&o.asnDB, "asn-db", "", "a local IP-to-ASN .mmdb (DB-IP ASN Lite or IPinfo Lite) to map exits to ASes")
	fs.StringVar(&o.liveness, "liveness-name", defaultLiveness, "the name asked to see a resolver answers")
	fs.StringVar(&o.exit, "exit", "ip", "how exits are written: ip (with the AS if -asn-db), asn (the AS only) or none")
	fs.StringVar(&o.out, "o", "", "the results file (default measurements/CC/DATE-LABEL.jsonl)")
	fs.DurationVar(&o.gap, "gap", check.MinGap, "the least time between two queries (at least 1s)")
	fs.IntVar(&o.perEndpoint, "per-endpoint", check.MaxPerEndpoint, "the most queries to one endpoint (at most 12)")
	fs.DurationVar(&o.interval, "interval", check.MinInterval, "the time between two resolvers (at least 30s)")
	fs.DurationVar(&o.timeout, "timeout", 5*time.Second, "how long to wait for an answer (1s to 30s)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected arguments %q: resolvers come from the lists, -id and -addr only", fs.Args())
	}
	return o, nil
}

// plan checks the options against the lists and turns them into a run's config.
func plan(o *checkOpts, now time.Time) (check.Config, string, error) {
	var cfg check.Config
	if !slices.Contains(lists.Countries, o.country) {
		return cfg, "", fmt.Errorf("-country: one of %v", lists.Countries)
	}
	if !slices.Contains(record.VantageKinds, o.kind) {
		return cfg, "", fmt.Errorf("-vantage-kind: one of %v", record.VantageKinds)
	}
	if !record.LabelRe.MatchString(o.label) {
		return cfg, "", fmt.Errorf("-vantage-label: %s", record.LabelRe)
	}
	if len(o.operator) > 80 || len(lists.FindAddrs(o.operator)) > 0 {
		return cfg, "", errors.New("-vantage-operator: a name of up to 80 characters, no address")
	}
	if o.asn < 0 {
		return cfg, "", errors.New("-vantage-asn: a positive AS number")
	}
	if o.timeout < time.Second || o.timeout > 30*time.Second {
		return cfg, "", errors.New("-timeout: 1s to 30s")
	}
	if !slices.Contains([]string{"ip", "asn", "none"}, o.exit) {
		return cfg, "", errors.New("-exit: ip, asn or none")
	}
	limits := check.Limits{Gap: o.gap, PerEndpoint: o.perEndpoint, Interval: o.interval}
	if err := limits.Validate(); err != nil {
		return cfg, "", err
	}
	transports := map[string]bool{}
	var trList []string
	for _, t := range strings.Split(o.transports, ",") {
		t = strings.TrimSpace(t)
		if !slices.Contains(record.Transports, t) {
			return cfg, "", fmt.Errorf("-transport: %q is not one of %v", t, record.Transports)
		}
		if !transports[t] {
			trList = append(trList, t)
		}
		transports[t] = true
	}
	if o.keyFile != "" && o.zone == "" {
		return cfg, "", errors.New("-probe-key-file needs -zone")
	}
	if o.zone != "" && !validZone(o.zone) {
		return cfg, "", errors.New("-zone: a domain name")
	}
	if len(o.addrs) > maxExplicit {
		return cfg, "", fmt.Errorf("-addr: at most %d addresses: nrcheck is not a scanner", maxExplicit)
	}

	repo, err := lists.Load(o.root)
	if err != nil {
		return cfg, "", fmt.Errorf("the lists under %s do not validate: %w", o.root, err)
	}
	ids := map[string]bool{}
	for _, id := range strings.Split(o.ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids[id] = true
		}
	}
	if o.includeDraft && len(ids) == 0 {
		return cfg, "", errors.New("-include-draft takes only the drafts named by -id")
	}
	found := map[string]bool{}
	var targets []check.Target
	want := func(id string) bool {
		if len(ids) == 0 {
			return true
		}
		if ids[id] {
			found[id] = true
			return true
		}
		return false
	}
	// -addr alone checks those addresses only
	if len(o.addrs) == 0 || len(ids) > 0 {
		names := []string{o.country}
		if !o.noGlobal {
			names = append(names, lists.Global)
		}
		seen := map[string]bool{}
		add := func(list string, r lists.Resolver) {
			if seen[list+"/"+r.ID] || !want(r.ID) {
				return
			}
			seen[list+"/"+r.ID] = true
			if t := check.TargetsOf(list, r, transports); len(t.Endpoints) > 0 {
				targets = append(targets, t)
			}
		}
		for _, name := range names {
			for _, r := range repo.Lists[name].Resolvers {
				add(name, r)
			}
			if name == o.country {
				for _, ref := range repo.Lists[name].Also {
					list, id, _ := strings.Cut(ref, "/")
					if r, ok := repo.Find(list, id); ok {
						add(list, r)
					}
				}
			}
		}
		if o.includeDraft {
			if df, ok := repo.Drafts[o.country]; ok {
				for _, d := range df.Resolvers {
					if ids[d.ID] {
						found[d.ID] = true
						targets = append(targets, check.DraftTarget(o.country, d, transports))
					}
				}
			}
		}
		for id := range ids {
			if !found[id] {
				return cfg, "", fmt.Errorf("-id %s: no such entry for %s (drafts need -include-draft)", id, o.country)
			}
		}
	}
	for i, s := range o.addrs {
		ap, err := lists.ParseAddrPort(strings.TrimSpace(s), 53, "customers")
		if err != nil {
			return cfg, "", fmt.Errorf("-addr: %w", err)
		}
		if t := check.ExplicitTarget(i+1, ap, transports); len(t.Endpoints) > 0 {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return cfg, "", errors.New("nothing to check with these options")
	}

	var key []byte
	if o.keyFile != "" {
		b, err := os.ReadFile(o.keyFile)
		if err != nil {
			return cfg, "", errors.New("-probe-key-file: cannot read it")
		}
		if key, err = dnsprobe.ParseKey(string(b)); err != nil {
			return cfg, "", fmt.Errorf("-probe-key-file: %w", err)
		}
	}

	day := now.UTC().Format(time.DateOnly)
	out := o.out
	if out == "" {
		out = filepath.Join(o.root, "measurements", o.country, day+"-"+o.label+".jsonl")
	}
	if !strings.HasSuffix(out, ".jsonl") {
		return cfg, "", errors.New("-o: a .jsonl file")
	}
	if _, err := os.Stat(out); err == nil {
		return cfg, "", fmt.Errorf("%s exists: choose another -vantage-label or -o", out)
	}
	liveness := "custom"
	if o.liveness == defaultLiveness {
		liveness = defaultLiveness
	}
	if !validZone(o.liveness) {
		return cfg, "", errors.New("-liveness-name: a domain name")
	}
	cfg = check.Config{
		Header: record.Header{
			Type: "run", Schema: record.Schema, Tool: "nrcheck", ToolVersion: version, Date: day,
			Started: now.UTC().Format(record.Minute),
			Vantage: record.Vantage{Country: o.country, Kind: o.kind, Label: o.label, Operator: o.operator, ASN: o.asn},
			Options: record.Options{
				Transports: trList, Liveness: liveness, Zone: o.zone != "", Probe: key != nil,
				Draft: o.includeDraft, Explicit: len(o.addrs), Control: !o.noControl, ExitDetail: o.exit,
				ASNDB: o.asnDB != "", GapMs: int(o.gap / time.Millisecond), PerEndpoint: o.perEndpoint,
				IntervalS: int(o.interval / time.Second), TimeoutMs: int(o.timeout / time.Millisecond),
			},
		},
		Targets: targets, Liveness: o.liveness, Zone: o.zone, ProbeKey: key, Control: !o.noControl,
		ExitDetail: o.exit, Limits: limits, Timeout: o.timeout, VantageCC: o.country,
	}
	return cfg, out, nil
}

func validZone(s string) bool {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if len(s) == 0 || len(s) > 200 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

func cmdCheck(args []string, log io.Writer) error {
	o, err := checkFlags(args)
	if err != nil {
		return err
	}
	cfg, out, err := plan(o, time.Now())
	if err != nil {
		return err
	}
	if o.asnDB != "" {
		db, err := check.OpenMMDB(o.asnDB)
		if err != nil {
			return fmt.Errorf("-asn-db: %w", err)
		}
		defer db.Close()
		cfg.ASN = db
	}
	n := 0
	for _, t := range cfg.Targets {
		n += len(t.Endpoints)
	}
	fmt.Fprintf(log, "nrcheck %s: %d resolvers, %d endpoints, a query a %s at most, %s between resolvers; Ctrl-C stops and keeps what it has\n",
		version, len(cfg.Targets), n, cfg.Limits.Gap, cfg.Limits.Interval)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run, err := check.Run(ctx, cfg)
	if err != nil {
		return err
	}
	if err := writeRun(out, run); err != nil {
		return err
	}
	fmt.Fprintf(log, "wrote %s and its .md: %d queries\n", out, run.End.Queries)
	var exits []string
	for _, r := range run.Results {
		if r.Exit != "" && !slices.Contains(exits, r.Exit) {
			exits = append(exits, r.Exit)
		}
	}
	if len(exits) > 0 {
		fmt.Fprintf(log, "exits written (resolvers' addresses): %s\nif one of them is your own address, run again with -exit asn before you send it\n", strings.Join(exits, ", "))
	}
	return nil
}

func writeRun(path string, run *record.Run) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var b bytes.Buffer
	if err := record.Write(&b, run); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b.Bytes()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.WriteFile(strings.TrimSuffix(path, ".jsonl")+".md", []byte(record.Summary(run)), 0o644)
}

func cmdList(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	root := fs.String("root", ".", "the checkout of niko-resolvers")
	country := fs.String("country", "", "the country")
	draft := fs.Bool("include-draft", false, "show the drafts too")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo, err := lists.Load(*root)
	if err != nil {
		return err
	}
	names := []string{*country, lists.Global}
	if *country == "" {
		names = append(slices.Clone(lists.Countries), lists.Global)
	} else if !slices.Contains(lists.Countries, *country) {
		return fmt.Errorf("-country: one of %v", lists.Countries)
	}
	for _, name := range names {
		for _, r := range repo.Lists[name].Resolvers {
			var eps []string
			for _, e := range check.TargetsOf(name, r, map[string]bool{"udp": true, "tcp": true, "dot": true, "doh": true}).Endpoints {
				eps = append(eps, e.Label)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", name, r.ID, r.Access, r.Filtering, r.Operator, strings.Join(eps, " "))
		}
		if name == *country {
			for _, ref := range repo.Lists[name].Also {
				fmt.Fprintf(w, "%s\talso %s\n", name, ref)
			}
		}
	}
	if *draft {
		for _, cc := range names {
			if df, ok := repo.Drafts[cc]; ok {
				for _, d := range df.Resolvers {
					fmt.Fprintf(w, "%s-draft\t%s\t%s\tAS%d %s\t%s\n", cc, d.ID, d.Class, d.ASN, d.ASOrg, d.Address)
				}
			}
		}
	}
	return nil
}

func cmdSummarize(args []string) error {
	fs := flag.NewFlagSet("summarize", flag.ContinueOnError)
	out := fs.String("o", "", "the summary file (default: the run's file with .md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("summarize takes one .jsonl")
	}
	in := fs.Arg(0)
	f, err := os.Open(in)
	if err != nil {
		return err
	}
	defer f.Close()
	run, err := record.Parse(f)
	if err != nil {
		return fmt.Errorf("%s: %w", in, err)
	}
	if *out == "" {
		*out = strings.TrimSuffix(in, ".jsonl") + ".md"
	}
	return os.WriteFile(*out, []byte(record.Summary(run)), 0o644)
}

func cmdValidate(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	root := fs.String("root", ".", "the checkout of niko-resolvers")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validate.Repo(*root); err != nil {
		return err
	}
	fmt.Fprintln(w, "ok")
	return nil
}

// cmdBuild writes a release's resolvers.json and its unsigned manifest.json (docs/RELEASES.md). Every number is
// given: nothing is read from the clock, so a build is the same from the same checkout.
func cmdBuild(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	root := fs.String("root", ".", "the checkout of niko-resolvers")
	out := fs.String("o", "", "the directory to write resolvers.json and manifest.json to")
	epoch := fs.Int64("epoch", -1, "the release's epoch (0 for test vectors only)")
	ver := fs.Int64("version", 0, "the release's version within its epoch, from 1")
	built := fs.Int64("built", 0, "the build's time, unix seconds: the built commit's time (git show -s --format=%ct)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *out == "" || *epoch < 0 || *ver == 0 || *built == 0 {
		return errors.New("build takes -o, -epoch, -version and -built, and no other arguments")
	}
	warns, err := release.Write(*root, *out, *epoch, *ver, *built)
	if err != nil {
		return err
	}
	for _, s := range warns {
		fmt.Fprintln(os.Stderr, "nrcheck build: warning:", s)
	}
	fmt.Fprintf(w, "wrote %s and %s (unsigned) to %s\n", release.DataName, release.ManifestName, *out)
	return nil
}

// registryPath is the registry of vantage points, the owner's alone to change.
const registryPath = "data/vantages.yaml"

// measurementRe is a measurement file's path: its label is the third group.
var measurementRe = regexp.MustCompile(`^measurements/[a-z]{2}/(\d{4}-\d{2}-\d{2})-([a-z0-9][a-z0-9-]{0,39})(\.jsonl|\.md|\.tunnel\.yaml)$`)

// cmdAuthorship binds measurements to their registered submitters (docs/RELEASES.md «Outside contributions»): CI
// runs it on a pull request with the registry as the base branch has it and as the pull request has it, the base's
// tree, the numeric GitHub ids of the pull request's author and of the repository's owner, and the files the pull
// request adds, changes or deletes.
func cmdAuthorship(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("authorship", flag.ContinueOnError)
	base := fs.String("base", "", "the registry of vantage points as the base branch has it (an empty file: none)")
	head := fs.String("head-registry", "", "the registry as the pull request has it (an empty file: none)")
	tree := fs.String("base-tree", "", "a checkout of the base branch")
	author := fs.Int64("author-id", 0, "the pull request author's numeric GitHub id")
	owner := fs.Int64("owner-id", 0, "the repository owner's numeric GitHub id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *base == "" || *head == "" || *tree == "" || *author <= 0 || *owner <= 0 {
		return errors.New("authorship takes -base, -head-registry, -base-tree, -author-id and -owner-id, then the changed files")
	}
	var regs [2]map[string]lists.Vantage
	for i, path := range []string{*base, *head} {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if regs[i], err = lists.ParseVantages(b); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	labels, err := baseLabels(*tree)
	if err != nil {
		return err
	}
	if err := errors.Join(authorship(regs[0], *author, *owner, fs.Args()), registration(regs[0], regs[1], labels)); err != nil {
		return err
	}
	fmt.Fprintf(w, "authorship: ok, %d changed files\n", fs.NArg())
	return nil
}

// baseLabels are the labels of every measurement file in the base's tree, of any country and date.
func baseLabels(tree string) (map[string]bool, error) {
	out := map[string]bool{}
	dirs, err := os.ReadDir(filepath.Join(tree, "measurements"))
	if err != nil {
		return nil, fmt.Errorf("-base-tree: %w", err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(tree, "measurements", d.Name()))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if _, label, ok := record.SplitName(f.Name()); ok {
				out[label] = true
			}
		}
	}
	return out, nil
}

// registration: a label the pull request registers is fresh, with no measurement file in the base at all (any
// country, any date), so that nobody can file under it ahead of its registration and have that count; and a
// registered entry never changes but by removal (its note aside): a new account or since would hand its history to
// someone else, a new contributor or AS would count its past files again (one person's two labels as "two
// contributors"). A fix is a removal and a fresh label.
// Files the same pull request adds under a new label are the owner's, who alone may change the registry.
func registration(base, head map[string]lists.Vantage, baseLabels map[string]bool) error {
	var errs []error
	for _, label := range slices.Sorted(maps.Keys(head)) {
		h := head[label]
		b, ok := base[label]
		b.Note, h.Note = "", ""
		switch {
		case !ok && baseLabels[label]:
			errs = append(errs, fmt.Errorf("%s: the label already has measurements in the base: register a fresh label", label))
		case ok && b != h:
			errs = append(errs, fmt.Errorf("%s: a registered entry does not change: remove it and register a fresh label", label))
		}
	}
	return errors.Join(errs...)
}

// authorship: a change of the registry is the owner's; a measurement file under a registered label is its
// registered account's. Accounts compare by numeric id, never by login, which can be renamed and taken by someone
// else. Other files are anyone's.
func authorship(reg map[string]lists.Vantage, author, owner int64, files []string) error {
	var errs []error
	for _, f := range files {
		f = path.Clean(filepath.ToSlash(f))
		if f == registryPath {
			if author != owner {
				errs = append(errs, fmt.Errorf("%s: only the owner changes the registry of vantage points", f))
			}
			continue
		}
		m := measurementRe.FindStringSubmatch(f)
		if m == nil {
			continue
		}
		if v, ok := reg[m[2]]; ok && author != v.GitHubID {
			errs = append(errs, fmt.Errorf("%s: the label %s is registered to another GitHub account than this pull request's author", f, m[2]))
		}
	}
	return errors.Join(errs...)
}
