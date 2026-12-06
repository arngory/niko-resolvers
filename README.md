# niko-resolvers

English | [Русский](README.ru.md)

Curated lists of DNS resolvers for DNS tunnels (dnstt, MasterDnsVPN, slipstream), by country, and `nrcheck`, a tool to
check them from where you are and to send your results back by pull request.

**Status: first version.** The lists hold what a desk study of 2026-12-05 could back with a source. Nothing consumes
them yet. [Niko](https://github.com/arngory/niko) is to read them as signed releases, built by `nrcheck build`:
[docs/RELEASES.md](docs/RELEASES.md) (a draft; no release is tagged yet).

## Layout

| What | Where |
|---|---|
| curated resolvers of a country | `countries/<cc>/resolvers.yaml` (`ru`, `cn`, `kz`, `kg`, `uz`) |
| international public resolvers | `global/resolvers.yaml` |
| drafts: open resolvers found by scanners | `countries/<cc>/draft-scanned.yaml` |
| a hint of what an AS is (never drops an address) | `data/as-kinds.yaml` |
| results of runs | `measurements/<cc>/<date>-<label>.jsonl` and its `.md` summary |
| results of tunnel sessions | `measurements/<cc>/<date>-<label>.tunnel.yaml` |
| the registry of vantage points whose measurements count (the owner's) | `data/vantages.yaml` |
| the release signing key | `keys/resolvers.pub` |
| the release format | [docs/RELEASES.md](docs/RELEASES.md) |
| the tool | `cmd/nrcheck`, `internal/` |

A country file also has `notes` (what is known of DNS control there, with dates), `also` (entries of other lists
worth checking from that country, as `<list>/<id>`) and `excluded` (what was left out and why, never with an address).

## An entry

```yaml
- id: yandex-basic                 # a-z 0-9 -, unique in the file
  operator: Yandex DNS, Basic mode
  asn: [13238]                     # AS of the endpoints' addresses, from DB-IP IP to ASN Lite
  country: ru                      # where the operator is
  endpoints:
    - udp: 77.88.8.8               # address[:port], 53 by default
    - tcp: 77.88.8.8
    - tls: common.dot.dns.yandex.net   # DoT, host[:port], 853 by default; the host name is the SNI
      ip: 77.88.8.8                # optional: connect here instead of resolving the name
    - tls: 1.1.1.1                 # DoT by address: no SNI, the certificate is checked against the address,
      sni: one.example             #   or against sni if given
    - https: https://common.dot.dns.yandex.net/dns-query   # DoH
      ip: 77.88.8.8
      note: answers over HTTP/2 only
  access: public                   # public | customers | unknown
  filtering: none                  # none | blocklist-state | malware | ads | family | rewrites | unknown
  tier: national                   # isp | national | global: the order a client tries (docs/RELEASES.md §2.4)
  sources:
    - url: https://dns.yandex.ru/
      kind: operator-doc           # first-hand | operator-doc | secondhand
      date: 2026-08                # what the source describes or when it was published, if it says (YYYY-MM[-DD])
      checked: 2026-12-05          # when a maintainer read it
      note: ...
  notes: ...
```

- `first-hand`: someone reports what they measured or saw; `operator-doc`: the operator's own page; `secondhand`: a
  retelling, an aggregator, an old list.
- `access: customers`: an operator's resolver for its own subscribers, such as MTS's business resolvers or the private
  addresses MegaFon hands out. Only such an entry may have a private address.
- `tier`: `isp` (a provider's resolver for its subscribers or the public), `national` (a country's own public service,
  such as Yandex or NSDI) or `global` (the entries of `global/resolvers.yaml`, and only those). Proposed 2026-12-06,
  to be agreed with the client.
- Every entry needs a source. An address a scanner found is not a source: it goes to the drafts, if anywhere.

## Draft lists

`countries/<cc>/draft-scanned.yaml` holds open resolvers that scanners found, apart from the curated lists, each with
`status: draft`, the scanner's name, URL and the day the address was seen, a `class` and the `evidence` for it. They
are drafts because:

- an open resolver found by scanning is often a misconfigured home router or another third party's machine, not a
  public service: tunnelling through it uses someone's device without their consent;
- such resolvers die or change often;
- some are run by state bodies, or may be honeypots.

### Classes and evidence

Every address is classified by what is known **of that address**, never by its AS. The owner's rules (2026-12-06):

- An address is `cpe` **only with concrete evidence that it is one natural person's subscriber line**: not the
  provider's router, not its DNS servers, not its infrastructure at all. `cpe` is never listed, not even as a draft,
  and nothing in the drafts reaches it today: that needs proof of a person, which a registry's pool marker is not.
- Legal entities and individual entrepreneurs (ИП) are not natural persons: an address assigned to a company or an
  ИП is not `cpe`.
- Evidence that shows a subscriber line or pool, but not who the subscriber is, makes the class `subscriber` (the
  owner's decision of 2026-12-06: such addresses go into the drafts for now). It does not say the address is a
  person's, a router or a server: a pool marker sits on company mail servers and static business pools too.
- **No evidence means `unknown`**, not `cpe` and not `subscriber`.
- A provider's own resolvers come first for users, then the general options for the country (the `tier` of
  [docs/RELEASES.md](docs/RELEASES.md) §2.4).

| `class` | What it says | In a draft file |
|---|---|---|
| `isp-resolver` | the provider's DNS service: a PTR such as `ns*`, `dns*`, `resolver*`, `cache*`; a netname or descr naming DNS; a provider-published address | yes |
| `isp-infra` | the provider's own network: routers, backbone, servers (a PTR such as `gw`, `core`, `border`) | yes |
| `business` | assigned to a legal entity or an individual entrepreneur (an inetnum with a company in `descr`, a `b2b` or `business` pool) | yes |
| `hosting` | a data centre, cloud or VPS | yes |
| `subscriber` | the evidence shows a subscriber line or pool, not who the subscriber is: a pool marker in the registry block (`pppoe`, `dsl`, `dhcp`, `dynamic`, `broadband`, `ftth`, `fttb`, `abon`...), a subscriber-style PTR, or an inetnum assigned to a private person | yes |
| `unknown` | no evidence either way | yes |
| `cpe` | one natural person's subscriber line, proven; reserved, no address has it | **never**: the validator refuses it in a draft |

Every address but `unknown` carries `evidence`, a list of `{source, field, value, date}`: `source` is `ripe-db` (an
inetnum read through RIPEstat), `apnic-rdap`, `ipinfo` (the PTR), `peeringdb` or `as-kinds`; `value` is the
registry's own text, quoted as it is; `date` is the day it was read. The deciding fact comes first. A natural
person's name is never copied. When any `descr` line or the netname of a record shows a person or an individual
entrepreneur, every `descr` line and the netname of that record are dropped and one value stands for them:
`registry: assigned to a private person` (or `... to an individual entrepreneur`). A PTR that looks like it names a
person is written `ptr: names a person (redacted)`. A PTR is quoted only when it is what decides.

`nrcheck validate` refuses a draft with a class that is not one of those listed as in a draft file, with `cpe`, with no evidence (but
`unknown`), with an unknown source or a bad date; with a person's name in an evidence value, in `as_org` or in
`notes` (a first name, a Russian patronymic, a possessive such as `Petrov's`, an entrepreneur's marker such as `IE`, `PE`,
`FOP`, `ИП` in a netname or descr, a surname-like label in a PTR); with an `as_org` other than the placeholder for an AS
marked `person: true`; and, failing closed, a listed draft whose evidence shows a **subscriber pool**: `pppoe`,
`dsl`/`adsl`/`xdsl`, `dhcp`, `dynamic`, `broadband`, `ftth`/`fttb`, `abon...`/`абонент...`, `home users`, `private
person`, unless its class is `subscriber`. The exceptions are a class backed by a stronger, named fact: an `isp-resolver` or
`isp-infra` with a PTR, and a `business` whose evidence says `legal`, `business`, `b2b` or `corporate`. A first name
beside a legal form (`LTD Darya`) is a company. The words and patterns are in `internal/lists/rules.yaml`, which
`scripts/classify.py` reads too; `scripts/test_classify.py` checks that the two agree.

The data are read once, from public registries and never from the addresses themselves, and cached outside the
repository: RIPE DB through RIPEstat (`whois`) and APNIC through RDAP for the inetnum, ipinfo for the PTR, PeeringDB
for the AS. `scripts/classify.py` holds the rules in code and rebuilds the draft files from such a cache.

### What else is in the rules

- `nrcheck` never takes a draft by default: only with `-include-draft` and the draft's `-id`, at the same pace.
- **Access providers' ASes are not dropped.** `data/as-kinds.yaml` is only a hint about an AS (`isp`, `isp-infra`,
  `hosting`, `enterprise`, `unknown`, and PeeringDB's `info_type` where the network is listed); it never drops an
  address and never decides a class. Before 2026-12-06 whole ASes marked `residential-or-cpe` were dropped, and with
  them most of what the scanner found in Russia, Kazakhstan, Kyrgyzstan and Uzbekistan.
- Addresses of state bodies (`state: true` in `data/as-kinds.yaml`, such as AS207966 AO "State Technical Service",
  Kazakhstan) are never listed. `nrcheck validate` enforces this.
- A draft moves to `resolvers.yaml` only with a documented operator source, or after measurements from several places
  show it is a stable service meant for the public.
- A scanner's list is used only where its terms allow copying it. wirewiki's terms forbid scraping, so its pages are
  not used; public-dns.info did not answer on 2026-12-05.

The drafts today come from [trickest/resolvers](https://github.com/trickest/resolvers) (MIT) at commit
[`6047aa832a85`](https://github.com/trickest/resolvers/blob/6047aa832a85852caa6ec7d0c2e071bd823a749e/resolvers.txt)
(2026-10-16): its addresses in the five countries by DB-IP IP to Country Lite (2026-11-01), classified on
2026-12-06. What came of them:

| Country | In the list | isp-resolver | isp-infra | business | hosting | subscriber | unknown | Listed (drafts) | State bodies (not listed) | Already curated |
|---|---|---|---|---|---|---|---|---|---|---|
| ru | 984 | 8 | 3 | 177 | 42 | 190 | 550 | 970 | 8 | 6 |
| cn | 91 | 2 | 0 | 0 | 86 | 0 | 0 | 88 | 0 | 3 |
| kz | 15 | 0 | 0 | 1 | 1 | 0 | 13 | 15 | 0 | 0 |
| kg | 14 | 0 | 0 | 0 | 0 | 8 | 6 | 14 | 0 | 0 |
| uz | 14 | 0 | 0 | 2 | 0 | 1 | 11 | 14 | 0 | 0 |

Earlier these 199 `subscriber` addresses were left out as `cpe`; the owner decided that for now they are listed, each with its evidence and nothing else known about the subscriber. Of the 199, 129 have only a
pool marker on the registry block (81 of them no PTR), 53 a subscriber-style PTR, and 17 a registry record assigned
to a private person (some are /23 PI blocks, which look like a small ISP, not a subscriber line). A draft never
reaches a release without measurements and review, so none of this is used before that.

Before 2026-12-06 the drafts kept 113 addresses in Russia, 87 in China, 2 in Kazakhstan and none in Kyrgyzstan or Uzbekistan: whole access ASes were dropped as `residential-or-cpe` (857, 1, 13, 14 and 14 addresses).

The state bodies left out in Russia are universities, research and medical institutes and city administrations under
state or municipal ownership; NSDI's own addresses are curated. A `subscriber` count is the number of addresses with
evidence of a subscriber line or pool, not of open resolvers on subscribers' routers in general. Of China's drafts, 85 are other
addresses in 223.5.5.0/24 and 223.6.6.0/24, the networks of AliDNS's 223.5.5.5 and 223.6.6.6. Most `unknown` addresses sit
in a provider's address block whose registry entry names only the provider: no evidence of a subscriber line, so they
stay listed. An address whose evidence shows a subscriber pool by any of the indicators below, and has no stronger fact
behind another class, is `subscriber`. When a draft is promoted (docs/RELEASES.md §7), a `subscriber` address is not a
candidate until a maintainer has looked at it.

## nrcheck

Go 1.27.4. From a checkout:

```sh
go build -o nrcheck ./cmd/nrcheck
./nrcheck list -country ru
./nrcheck check -country ru -vantage-kind mobile -vantage-label mts-msk -vantage-operator MTS -vantage-asn 8359
```

`check` writes `measurements/ru/<date>-mts-msk.jsonl` and its `.md` summary. `nrcheck build -o DIR -epoch E -version
N -built UNIX` writes a release's `resolvers.json` and unsigned `manifest.json` ([docs/RELEASES.md](docs/RELEASES.md)
§9). Options of `check`:

| Option | What |
|---|---|
| `-id a,b` | only these entries |
| `-transport udp,tcp,dot,doh` | only these transports |
| `-addr 192.0.2.1[:port]` | an address you were given, such as your network's own resolver (DHCP, PCO): over UDP and TCP; up to 4, no names, ranges or subnets. Alone, it checks only those addresses |
| `-no-global` | leave out `global/resolvers.yaml` |
| `-include-draft -id d-…` | a draft, by its id |
| `-zone t.example.com` | a tunnel zone you run: TXT queries for names of about 100 and 250 characters of random base32 labels under it |
| `-probe-key-file FILE` | with `-zone`: two [dnsprobe-v1](https://github.com/arngory/raycontrol/blob/main/docs/spec/dnsprobe-v1.md) probes, small and large. The key is read from a file only, never from a flag or the environment |
| `-asn-db FILE.mmdb` | a local IP-to-ASN database to map exits to ASes (below) |
| `-exit ip\|asn\|none` | how exits are written (default `ip`) |
| `-liveness-name NAME` | the name asked to see a resolver answers (default `example.com`) |
| `-gap`, `-per-endpoint`, `-interval`, `-timeout` | a slower pace; never a faster one |
| `-no-control` | skip the port-53 interception controls |

### What it does

For each endpoint, one after another:

1. liveness: an A query for a neutral name;
2. the exit, the address the resolver asks from: `whoami.akamai.net` A and `o-o.myaddr.l.google.com` TXT (not for
   Chinese resolvers or from China: the GFW forges answers for google.com names). Google's answer also says whether
   the resolver passes your subnet on (EDNS Client Subnet);
3. with `-zone`: the tunnel-shaped names;
4. with `-zone` and `-probe-key-file`: dnsprobe small and large, which tell whether the resolver brings the zone's
   queries to the node, whether a large answer comes back, and what EDNS size and 0x20 the node saw.

Once per run, the port-53 interception controls: `which.opendns.com` TXT to 208.67.222.222 (an answer "I am not an
OpenDNS resolver" means something else answered) and CHAOS `id.server` to 8.8.8.8 (Google does not answer it, so any
TXT is someone else's), each over UDP and TCP.

The pace is built in and can only be made slower: at most one query a second in the whole run, at most 12 queries to
one endpoint (address and transport), 30 seconds between resolvers, and an endpoint stops after 2 timeouts in a row.
So a run costs 30 seconds per resolver and a few seconds per endpoint (Russia's list with the global one has 21
resolvers and over a hundred endpoints), more when endpoints time out. Ctrl-C stops it and keeps what it has.

### What it does not do

- It is **not a scanner**. It takes only the resolvers of these lists, or up to four single addresses you give it. It
  takes no subnets, no ranges and no files of addresses.
- It does not run a tunnel or measure its speed: for that, a tunnel client through the resolver.
- It does not go online for anything else: no ASN service, no update check. With `-asn-db` it reads a local file.
  DoT and DoH endpoints given by name (without `ip`) are looked up through your system's resolver when connecting.

### Privacy

A run file says where it was made from only as you describe it: country, kind (`hosting`, `mobile`, `wired`), and
optionally an operator name and AS number. It never holds:

- your address. Errors are written as a status (`timeout`, `refused`, `tls`, …), never as an error's text, which may
  hold your local address;
- your subnet: Google's ECS answer is written only as `ecs: true` or `false`;
- your tunnel zone or your probe key: only that they were used;
- an exit that is yours: one in the subnet Google reported, or next to an address of your machine, is written as
  `redacted: submitter`; one of a private address you gave with `-addr` is written as its AS at most.

An exit is the resolver's address, not yours. But if you run your own resolver (on your router, say), its exit is your
address: `nrcheck` prints the exits it wrote at the end; if one is yours, run again with `-exit asn`. `nrcheck
validate` refuses a run with an address anywhere but in an endpoint of the lists or an exit, or with a client subnet.

### ASN databases

No database ships with this repository. To map exits to ASes, download one yourself and pass it with `-asn-db`:

- [DB-IP IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) (CC BY 4.0), the `.mmdb` file;
- or [IPinfo Lite](https://ipinfo.io/lite) (CC BY-SA 4.0, needs an account).

The `asn` fields of the lists are DB-IP IP to ASN Lite's (snapshot of 2026-11-01). IP Geolocation by
[DB-IP](https://db-ip.com).

## Results

`measurements/<cc>/<date>-<label>.jsonl`, one JSON object per line: the run's header (`type: run`: tool version,
date, vantage, options), the controls (`type: control`), then for each endpoint its results (`type: result`, one per
query: check, status, rcode, time, answers, exit, ECS, probe) and its end (`type: endpoint`: queries, why it stopped),
and the end of the run (`type: end`). `nrcheck summarize` writes the `.md`; `nrcheck validate` checks that the two
agree.

`measurements/<cc>/<date>-<label>.tunnel.yaml`, written by hand: what real tunnel sessions (dnstt, MasterDnsVPN,
slipstream) through entries of the lists did from a vantage point, at most 50 queries a second and 15 minutes a
session. A release takes its summaries from both files ([docs/RELEASES.md](docs/RELEASES.md) §4). See
[measurements/README.md](measurements/README.md).

## Contributing

Pull requests with servers and with results are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). In short:

- a server: an entry in the country's `resolvers.yaml` with a source (an operator page, or a first-hand report); never
  an address from a scanner;
- results: run `nrcheck check`, read the `.jsonl` and `.md` it wrote, make sure no address of yours is in them, and
  open a pull request with both files.

CI runs `go vet`, `go test`, `nrcheck validate`, `nrcheck build`, `nrcheck authorship` and gitleaks on every pull
request.

## Licenses

- Code (`cmd/`, `internal/`): GPL-3.0-or-later, see [LICENSE](LICENSE). Copyright (C) 2026 arngory and contributors.
  `internal/dnsprobe` is taken from Niko's `libcore/dnsprobe` (GPL-3.0-or-later).
- Data (`countries/`, `global/`, `data/`, `measurements/`): CC BY 4.0, see [LICENSE-DATA](LICENSE-DATA). The `asn`
  fields and the drafts' `as_org` come from DB-IP IP to ASN Lite (CC BY 4.0): IP Geolocation by [DB-IP](https://db-ip.com).
