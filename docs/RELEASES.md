# Releases: signed resolver lists for Niko

Status: **draft**. The design was agreed between the server lead and the Niko client on 2026-12-05; every decision
below is of that day unless it says otherwise. Nothing is released yet: the key of epoch 1 exists (§3.5), and the
release workflow is §8.2's.

A release is the curated lists of this repository built into one file, `resolvers.json`, that Niko can trust: signed,
versioned and immutable. Niko uses it in place of its hardcoded per-country map of resolvers for DNS tunnels (dnstt,
MasterDnsVPN, slipstream).

The machinery is that of raycontrol's [rules-v1](https://github.com/arngory/raycontrol/blob/main/docs/spec/rules-v1.md)
(§2.6, where the files are and how tags are read; §3, signatures), whose byte-exact form is
[niko-routes' FORMAT.md](https://github.com/arngory/niko-routes/blob/main/docs/FORMAT.md). This document gives the
differences; where it says nothing, those hold. Niko reads both with one libcore package, parameterised by the tag
prefix, the trusted comment's prefix, the key set and the caps (§11).

| | niko-routes (rules-v1) | niko-resolvers |
|---|---|---|
| tag | `m<E>.<N>` | `r<E>.<N>` |
| trusted comment | `niko-routes manifest m<E>.<N>` | `niko-resolvers manifest r<E>.<N>` |
| keys | lists key, freshness key | one key |
| `timestamp.json`, expiry | yes, 14 days | **none** (§3.2) |
| who reads | node, relay, client | client only |
| files | many, up to 32 MiB each | one, `resolvers.json`, up to 1 MiB |
| manifest | up to 1 MiB | up to 4 KiB |
| build time | `issued` | `built` |

## 1. Where a release is

| What | Where |
|---|---|
| a release | the commit of the tag `r<E>.<N>` (`r1.12`); at the root of that commit: `manifest.json`, its signatures and `resolvers.json` |
| a file of a release | `https://raw.githubusercontent.com/arngory/niko-resolvers/<commit SHA>/<name>` |
| the list of releases | `refs/tags/r*` over git smart-HTTP (§1.1) |

- The release commit is the built commit of `main` plus those three files at the root, with that commit as its only
  parent. It is pushed only as the tag; no branch holds it, so `main` never carries a release's files.
- Releases are **protected tags** (§8.3): never deleted, never moved.
- **Names are canonical:** `E` and `N` decimal, no leading zeros, each at most 2^53. The tag name must equal
  `"r" + manifest.epoch + "." + manifest.version` byte for byte; otherwise the tag is false (an alarm, never a
  release; `r1.08` holding version 8 is false).
- Read only `refs/tags/r<E>.<N>`, never a branch of that name. For an annotated tag take the commit from the peeled
  line. **Fetch files by the commit SHA**, never by the tag's name.

### 1.1. Reading the tags

As rules-v1 §2.6, with the prefix `r`:

- **Protocol v2 first:** `POST https://github.com/arngory/niko-resolvers/git-upload-pack` with
  `Git-Protocol: version=2` and `Content-Type: application/x-git-upload-pack-request`; the body is `command=ls-refs`,
  `0001`, `peel`, one `ref-prefix refs/tags/r<E>.` for each epoch the reader takes (§3.3), `0000`.
- **Protocol v0 as the fallback**, `GET …/info/refs?service=git-upload-pack`, when v2 fails: another status or
  `Content-Type`, an answer that does not parse, **or one cut off before its final flush**. No fallback after a `403`
  or `429` from v2 in the same check, nor when the v2 answer went over 64 MiB (below). v0 lists every ref of the
  repository, `refs/pull/<N>/head` included, so it is read as a stream and never held whole.
- **Caps, the same for both:**
  - an answer of at most **64 MiB**; longer, and the check did not complete (v2: with no fallback to v0); a v0 answer
    cut off before its final flush does not complete it either. Refs outside `refs/tags/r<E>.` cost only their bytes;
  - of the canonical tags above the held version, the **4096** with the highest `N` are kept; the rest are only
    counted, as one alarm line (`<n> version tags below the 4096 highest not looked at`);
  - false names: the first **8** as alarm lines, the rest as **one** line;
  - a ref name over 256 bytes is cut: such a tag is not canonical, an alarm;
  - neither overflow leaves the check incomplete. Raise the epoch long before 4096 releases in one.
- Per check, fetch the manifests of at most the **4 highest tags above the held version**, highest first, and take
  the highest whose manifest verifies (§3.4). A false tag above it is an alarm but never hides it.

An **alarm** here is what rules-v1's reader raises, shown in Niko's diagnostics. It never takes away the list the
client holds or the embedded one.

## 2. Files

### 2.1. Canonical JSON

Both JSON files are written as FORMAT §3 says: keys sorted bytewise, no whitespace, **no final newline**, integers
only (no sign, fraction or exponent), strings in UTF-8 with only `"`, `\` and control characters escaped; the builder
refuses control characters, U+2028 and U+2029 in any string. Arrays of objects are sorted by the keys this document
names. Canonical form makes a build reproducible; a reader checks signatures and hashes over the bytes as fetched and
never re-serialises.

### 2.2. Strict reading

The rules of rules-v1 §3 («Строгое чтение JSON») and FORMAT §4, adapted. A reader refuses the whole file, for both
`manifest.json` and `resolvers.json`, on:

- invalid UTF-8; a byte-order mark; any byte after the top-level value (a final newline included);
- a duplicate key in any object; a key, after unescaping, not matching `[a-z][a-z0-9_]*`;
- a number not matching `0|[1-9][0-9]*`, or above 2^53;
- a `\u` escape that is a lone surrogate; nesting deeper than 32;
- a known key that is `null` or of the wrong type; a required key missing.

`manifest.json`, also on:

- `v` ≠ 1; `epoch` not one the reader has a key for (§3.3); `version` < 1; `built` < 1;
- a `files[]` entry without `name`, `sha256` or `size`; `sha256` not 64 lower-case hex; `size` above 1 MiB; two
  entries with one `name`; **no entry named `resolvers.json`**;
- a trusted comment other than §3.1's.

`resolvers.json`, also on:

- `v` ≠ 1; `resolvers` not an array of objects; `also` not an object of string arrays;
- an entry without `id`, `operator`, `country`, `asn`, `filtering`, `endpoints` or `measurements`; `id` not
  `[a-z0-9][a-z0-9-]{0,62}`; `country` neither `[a-z]{2}` nor `global`; two entries with one `country` and `id`;
- an endpoint without `transport`, `v4` or `v6`; an element of `v4` that is not an IPv4 literal, or of `v6` not an
  IPv6 literal (no zone, no IPv4-mapped form); a `udp` or `tcp` endpoint without `port`, or with a `host` or `url`;
  a `udp` or `tcp` endpoint with no address (`v4` and `v6` both empty); a `port` outside 1..65535; a `dot` endpoint
  without a `port`; a `doh` endpoint whose `url` is not `https://`, or not the plain form of the next list;
- **addresses that are not public:** any address of an endpoint (`v4`, `v6`: `udp`, `tcp`, and the bootstrap
  addresses of `dot` and `doh`) that is unspecified, loopback, link-local, multicast or private (RFC 1918, ULA
  `fc00::/7`, CGNAT `100.64.0.0/10`). The documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`) stay allowed, for test vectors;
- **hosts and URLs:** a `dot` `host` that is neither an RFC 1123 name nor an IP literal; a `doh` `url` that is not
  `https://` + a host (a name, an IPv4 address or a bracketed IPv6 address) + a port of 1..65535 if one is given + a
  path of plain characters, that is with userinfo, a query, a fragment or anything else (`https://x/y@z?` is such: a
  reader's URL parser could take another host from it), or whose host or port `net/url` reads differently;
- a measurement without `date` (`YYYY-MM-DD`) or `vantage`, or a `vantage` without `country` or `kind`; `rate_qps`
  without `throttled` or the reverse.

Unknown keys of valid grammar are ignored at every level, so later fields break no reader. An endpoint with an
unknown `transport`, a measurement with an unknown vantage `kind` and a `files[]` entry with another `name` are
skipped, and the file stays valid; an unknown `filtering` value is taken as `unknown`. Niko's reader is rules-v1's
strict decoder (niko-routes `internal/strictjson`); this repository has no refuse vectors of its own yet.

### 2.3. `manifest.json`

```json
{"built":1764892800,"epoch":1,"files":[{"name":"resolvers.json","sha256":"…","size":48211}],"v":1,"version":12}
```

| Key | Type | Meaning |
|---|---|---|
| `built` | number, required | build time, unix seconds: the commit time of the built `main` commit. Clients show it as the list's age |
| `epoch` | number, required | the key's epoch (§3.3) |
| `files` | array of objects, required, sorted by `name` | the release's files: today exactly one, `resolvers.json` |
| `v` | number, required | 1 |
| `version` | number, required, 1 … 2^53 | grows by release within an epoch |

| `files[]` key | Type | Meaning |
|---|---|---|
| `name` | string, required | `resolvers.json` |
| `sha256` | string, required | SHA-256 of the file, 64 lower-case hex |
| `size` | number, required | bytes, at most 1 MiB |

- **Caps:** `manifest.json` at most **4 KiB**, a `.minisig` at most 4 KiB, `resolvers.json` at most **1 MiB**. Read
  no further than the cap (or the manifest's `size`) and refuse what is longer. Check SHA-256 and size before
  parsing.

### 2.4. `resolvers.json`

```json
{"also":{"kz":["global/quad9","ru/yandex-basic"]},"resolvers":[{"asn":[13238],"country":"ru","endpoints":[{"port":53,"transport":"udp","v4":["77.88.8.1","77.88.8.8"],"v6":["2a02:6b8::feed:ff"]}],"filtering":"none","id":"yandex-basic","measurements":[{"date":"2026-12-05","dnstt":true,"probe_small":true,"rate_qps":20,"throttled":false,"udp":true,"vantage":{"asn":64500,"country":"ru","kind":"mobile"}}],"operator":"Yandex DNS, Basic mode","tier":"national"}],"v":1}
```

(An example of the form, not a measurement.)

| Key | Type | Meaning |
|---|---|---|
| `also` | object, required | per country (`[a-z]{2}`), entries of other lists worth trying from it, as `<country>/<id>`, sorted; only entries in this release. From the country list's `also`. Not in the design of 2026-12-05; added because kg, kz and uz have no entries of their own (§10) |
| `resolvers` | array of objects, required, sorted by `country`, then `id` | the entries |
| `v` | number, required | 1 |

An entry:

| Key | Type | Meaning |
|---|---|---|
| `asn` | array of numbers, always, sorted | the AS numbers of the endpoints' addresses (DB-IP IP to ASN Lite) |
| `country` | string | the list the entry is in: `[a-z]{2}` (lower-case ISO 3166-1 alpha-2), or `global` for international (often anycast) services. Not the operator's home, which the YAML's `country` holds and a release leaves out |
| `endpoints` | array of objects, always, sorted by `transport`, `url`, `host`, `port` | below |
| `filtering` | string | the repository's `filtering` value: `none`, `blocklist-state`, `malware`, `ads`, `family`, `rewrites`, `unknown` (§2.5) |
| `id` | string | the entry's id, unique within its `country` |
| `measurements` | array of objects, always, newest first (§4) | per-vantage summaries, at most 16 |
| `operator` | string | the operator's name, for display |
| `tier` | string, optional | Agreed with the client 2026-12-06. Where a client ranks the entry: `isp`, `national` or `global` (below). A reader that does not know the key ignores it (§2.2); one that meets another value ranks the entry last |

`tier` says who runs the service in relation to the user. It is the entry's own, from the YAML's `tier`, not
derived from `country`:

| `tier` | What | Examples |
|---|---|---|
| `isp` | a provider's resolver for its subscribers or for the public | MTS's business resolvers, MegaFon's, China Telecom Shanghai's |
| `national` | a country's own public service, not tied to one provider | Yandex DNS, NSDI, MSK-IX; AliDNS, DNSPod, 114DNS |
| `global` | an international service, mostly anycast; the entries of `global/resolvers.yaml` and only those | Google, Cloudflare, Quad9 |

The client orders by it (§7): the network's own resolvers first, then `isp` entries of the same country, then
`national`, then `global`. The build copies the YAML's value and checks the pairing (an entry is `global` exactly
when it is in the global list); it does not rank.

An endpoint:

| Key | `udp`, `tcp` | `dot` | `doh` |
|---|---|---|---|
| `transport` | `udp` \| `tcp` | `dot` | `doh` |
| `port` | number, required | number, required (853 by default in the YAML) | absent: the URL holds it |
| `host` | absent | the TLS server name (SNI) and the name the certificate is checked against; absent for DoT by address without a name, checked against the address | the URL's host when a name; absent when the URL holds an address |
| `url` | absent | absent | the DoH URL, `https://…` |
| `v4`, `v6` | the IP literals, at least one in all; **never a name** | addresses to connect to (bootstrap), possibly none | addresses to connect to (bootstrap), possibly none |

- Arrays `v4` and `v6` are always present, sorted (numerically, as `netip.Addr.Compare`), without repeats.
- One endpoint per transport and port for `udp` and `tcp`, per host and port for `dot`, per URL for `doh`: the YAML's
  endpoints are merged into these, and their `note`s left out.
- The bootstrap addresses are there because under a whitelist the system resolver may not resolve the host. With none,
  the client resolves the host itself.
- A `udp` or `tcp` endpoint is IP literals only: the build refuses a name, a range or a subnet (and `nrcheck
  validate` refuses them in the YAML already).

### 2.5. Filtering: what a client excludes

A tunnel's names are random labels under its own zone; any resolver that answers them from a list instead of asking
the zone breaks the tunnel.

| `filtering` | For a tunnel |
|---|---|
| `none` | fine |
| `malware`, `ads` | fine as a rule: a tunnel's zone is on no such list unless reported |
| `blocklist-state` | usable (NSDI carries tunnels in Russia), but the state sees the queries and can block the zone. Rank it lower |
| `unknown` | try it; rank it lower |
| `family` | **exclude**: family filters often answer NXDOMAIN for names they do not know, which ends a tunnel |
| `rewrites` | **exclude**: the resolver substitutes answers |

The build keeps every class, so a client can decide; Niko excludes `family` and `rewrites`.

## 3. Signing

### 3.1. The signature

- [minisign](https://jedisct1.github.io/minisign/), **prehashed `ED` form only**, as rules-v1 §3 and FORMAT §2: the
  legacy `Ed` form is refused. Over the bytes of `manifest.json` as fetched.
- `manifest.json.<key ID>.minisig`, the key ID in 16 upper-case hex digits as minisign prints it; a reader looks for
  that name for each key it trusts and for nothing else. `manifest.json.minisig` is a byte copy for a person checking
  by hand; no reader depends on it.
- The trusted comment is exactly **`niko-resolvers manifest r<E>.<N>`** (`niko-resolvers manifest r1.12`), the tag
  name with the manifest's own `epoch` and `version`: a signature of one release cannot pass for another, nor for a
  niko-routes manifest.
- **A second signature, ML-DSA-65** (hybrid-sig-v1, step 1): `manifest.json.<ML-DSA key ID>.mldsa65`, the ID in 16
  lower-case hex digits, the first 8 bytes of the SHA-256 of the raw public key `keys/resolvers.mldsa65.pub` (epoch 1: `9adea3d727449c92`). It is
  over the same bytes and the same trusted comment. A reader that pins no such key does not look for the file; one that
  does refuses a file that does not hold, and in step 1 still takes a release without the file (those before it).

### 3.2. One key, no timestamp, no expiry

- **One key**, separate from niko-routes' keys and from the release keys of Niko and raycontrol; none of those is
  taken for these releases, nor this one for them. It is **embedded in Niko only**: nodes do not read these releases.
- **No timestamp role and no expiry.** Expiry guards against a frozen list: an attacker who holds back new releases
  keeps clients on an old one. Here that costs little:
  - a frozen list only keeps old entries. It cannot add a resolver the owner did not sign;
  - whether a resolver carries the tunnel is decided per network anyway, by dnsprobe-v1
    ([raycontrol](https://github.com/arngory/raycontrol/blob/main/docs/spec/dnsprobe-v1.md)): the client asks the
    node's zone through the resolver and accepts only the node's MAC'd answer. A stale entry that no longer works
    fails that check and is passed over.

  Without them there is no freshness key, no scheduled signing job and no expiry that could lock clients out of a
  list they already hold.

### 3.3. Versions and epochs

- **The version is monotonic per epoch.** A reader never takes a version lower than the one it holds, **including the
  build-embedded snapshot** (§7): the embedded release is the floor. A manifest with the held version but another
  SHA-256 is refused and is an event: one version, one manifest.
- **A reader accepts only the epochs it has a key for.** Its table maps each epoch to its key(s). A release of a higher
  epoch it has a key for supersedes any release of a lower one; it never goes back to a lower epoch.
- **A new epoch needs a new key shipped in a Niko release.** That is how a leaked key is retired: a key that signed
  `r1.9007199254740992` would hold back every later release of its epoch, so the next Niko drops that epoch's key and
  carries a new one in a new epoch, as rules-v1 §3.4 does.
- **Epoch 0 is for test vectors only.** No production Niko carries a key for it, so a vector never verifies in a
  release build even if its throwaway key leaked into one. The first real epoch is 1. CI builds with epoch 0 (§9).

### 3.4. Verification order

1. List the tags (§1.1) of every epoch the reader has a key for and that is not below the held epoch.
2. For a tag above the held release, highest first (at most 4 per check): fetch `manifest.json` by the commit SHA,
   at most 4 KiB, and `manifest.json.<key ID>.minisig` for the epoch's key.
3. Verify the signature (§3.1) and its trusted comment; decode the manifest strictly (§2.2); check `epoch` and
   `version` against the tag's name and against the held release.
4. Fetch `resolvers.json` by the same SHA, at most the manifest's `size`; check size and SHA-256; decode it strictly.
5. Install the manifest and its `resolvers.json` together, atomically. Nothing about the clock decides it.

### 3.5. The key

| Epoch | Key ID | Public key |
|---|---|---|
| 1 | `7680551645ED98B5` | `RWS1mO1FFlWAdq8Y9864EFHkBHhA3Mahw/ozTum2XujWOHJ+SFRiNW21` |

Created by the owner on 2026-12-05. The public key is `keys/resolvers.pub` of this repository and goes in Niko's
build; `go test ./internal/release` checks that the file is a well-formed minisign Ed25519 public key with the ID of
this table.

## 4. Measurements in a release

### 4.1. Where they come from

`measurements/<cc>/` holds two kinds of file per vantage point and day, `<date>-<label>`
([measurements/README.md](../measurements/README.md)):

- `<date>-<label>.jsonl` (and its `.md`): an `nrcheck check` run, as before;
- `<date>-<label>.tunnel.yaml`: **new**, what real tunnel sessions through entries of the lists did from there. nrcheck
  does not run tunnels; the person who ran them writes it. `nrcheck validate` checks it like a run: format, file name,
  that each session names a curated entry (never a draft or an explicit address) and, **required**, one of its
  endpoints in the form nrcheck labels it (`udp://77.88.8.8:53`, `tls://host:853`, `https://…`), that no
  address is in it but an endpoint's, the pace caps of §4.3, and that its vantage is the run's of the same date and
  label if there is one.

For each entry, the build makes one summary per `<date>-<label>` that mentions it, from either file or both, **only
for a registered vantage point** (§5); files under other labels validate and stay in the repository as information,
but give no summary:

| Key | Type | From |
|---|---|---|
| `vantage` | object, required | the registered vantage point (§5): `kind` (`hosting` \| `mobile` \| `wired`) and `country`; for an outside one the registry's `asn`; for the project's own `project: true` and **no** `asn`. **Never** its label, operator name, contributor or any address |
| `date` | string, required | the day, `YYYY-MM-DD` |
| `probe_small`, `probe_large` | boolean | the run's `probe-small`, `probe-large` results: `true` if one came back `ok` (the node's MAC'd answer, of the size asked), `false` if they were sent and none did |
| `max_answer` | number | the most TXT bytes (the record's strings joined) in an `ok` probe answer: the largest answer the resolver passed intact |
| `udp`, `tcp` | boolean | whether any query of the run over that transport got an answer (`status: ok`); `false` if tried and none did |
| `edns` | number | the smallest EDNS size the node saw from the resolver, in `ok` or `small` probes; present whenever a probe saw one. slipstream relies on it (§6) |
| `case0x20` | boolean | whether the node saw 0x20 (mixed case) in a probe |
| `intercepted` | boolean | the run's port-53 controls: `true` if one saw interception. It describes the vantage's network, not the entry |
| `dnstt`, `masterdns`, `slipstream` | boolean | the tunnel file: `true` if a session of that engine through the entry worked end to end, `false` if all failed |
| `rate_qps`, `throttled` | number, boolean, together | the tunnel file: with `throttled: true`, the lowest rate in queries a second at which a session saw throttling begin; with `false`, the highest rate reached without it ("not reached at `rate_qps`") |

All but `vantage` and `date` are absent when the files say nothing of them.

- Per entry, the latest summary of each vantage point (its country, kind, AS and label) is kept, newest first, at most
  **16**; summaries are sorted by `date` descending, then vantage `country`, `kind`, `asn`.
- **A measurement is bound to endpoints.** A summary also remembers which endpoints it saw carry a tunnel's queries (a
  `probe-small` that came back from the node over that endpoint, or a session of that endpoint that worked), and a
  release publishes only those (§4.2). The summaries' own keys do not name them.
- A summary is **OK** when it shows the resolver carries a tunnel's queries: `probe_small` is `true`, or a session of
  any engine worked. A liveness answer alone is not OK: a resolver can answer `example.com` and still drop or rewrite
  a tunnel's names.

### 4.2. What is in a release

An entry is in a release when all of these hold:

- it is in a curated list (`countries/<cc>/resolvers.yaml` or `global/resolvers.yaml`); **never a draft**
  (`draft-scanned.yaml`), and never an address given with `-addr`; a draft's class `subscriber` (the evidence shows
  a subscriber line or pool, not who the subscriber is) is one more reason not to promote it unseen;
- `access: public`;
- **only the endpoints a counting measurement names with an OK result are published**, and in a merged endpoint (§2.4)
  only the addresses of those; an endpoint added to the curated YAML later is left out of a release until a
  measurement of it counts, so that a change to the lists cannot put an address in front of clients unmeasured. An
  entry left with no endpoint is left out;
- its kept summaries include an OK one from a project vantage point, or OK ones from **two registered vantage points
  with different contributors and different ASes** (§5).

**As of 2026-12-06 six entries qualify**, all from the project's `ru-hosting-1` vantage point (tunnel sessions of
2026-12-05): `global/cloudflare`, `global/google`, `global/quad9`, `ru/msk-ix`, `ru/nsdi`, `ru/yandex-basic`. Niko keeps its
hardcoded map for a country until a release has entries for it.

### 4.3. Measuring a rate

The rate comes from **real tunnel sessions at modest rates, never from a flood probe**: the measurer uses the tunnel
as a person would (pages, a download) and reads the rate of queries the tunnel client sent. Never more than:

- **50 queries a second** to one resolver address, over any 10 seconds;
- **15 minutes** per session, and one session at a time through one resolver from one vantage point.

`nrcheck validate` refuses a `rate_qps` above 50 or `minutes` above 15. Throttling "begins" when, at a steady rate, a
noticeable share of queries goes unanswered or answers slow so that the rate stops growing; the measurer says what
they saw in the session's `note`. Such a session is a load any of these public resolvers sees from one busy home: the
operators and other users of a resolver are not to notice it.

## 5. Outside contributions

(Added on 2026-12-05 by the server lead.)

- **A new resolver from a contributor** enters as an entry with **`access: unknown`**, with its source, as
  CONTRIBUTING.md says. It is never in a release until it has an OK measurement from a vantage point the project runs,
  or OK measurements from **two independent contributors in different ASes**; then a maintainer may set it `public`.
- **A contributed measurement** carries only the vantage kind, country, AS and date into a release, never the
  contributor's address; a project measurement not even the AS. `nrcheck check` writes a run in that form, ready for a pull request: no address, subnet, zone
  or key of the submitter (README «Privacy»). The label and the optional operator name stay in the repository's file,
  never in a release.
- **CI validates both**: the entry's format and source, the measurement's format, the absence of addresses and, for a
  tunnel file, the pace caps (§4.3).
- **Only measured endpoints are published (§4.2).** A pull request that adds an endpoint to an entry that is already
  measured does not put it in a release: a measurement must name that endpoint (the session's or run's `endpoint`)
  with an OK result, from a registered vantage point as above. `nrcheck validate` refuses a session whose `endpoint`
  is not one of the entry's.
- **Why the threshold:** to keep someone from slipping in a logging or poisoning resolver with a measurement of their
  own. The per-network dnsprobe-v1 check in the client is the second line of defence: a resolver that does not bring
  the node's MAC'd answer is not used for the tunnel.

The build applies the same threshold to every entry, the desk study's too: a measurement decides, not who added the
entry.

**The registry, `data/vantages.yaml`.** What a measurement file says of its own vantage point is the submitter's word:
one person could send two files claiming two ASes. So a measurement counts only through the registry, which **only
the owner changes**:

- each line is a vantage point: `label`, `country`, `kind`, `contributor` (a short handle the owner assigns, `project`
  for the project's own), `github_id` (the numeric GitHub user id whose pull requests alone may submit under this
  label; the owner's for a project vantage point), `github` (that account's login, for people reading the file
  only), `since` (the day the owner registered it, `YYYY-MM-DD`) and `asn`, **required for an outside vantage point
  and refused for a project one**;
- a measurement counts only if its label is in the registry with the same `country` and `kind`, for an outside
  vantage point the same `asn`, and its date is **not before the label's `since`**. The AS that counts is the
  registry's, not the file's;
- **a file's date and label are its name's, and its country its directory's**, the same that the authorship check
  below judges. A file that says otherwise inside is refused by `nrcheck validate`, and the build, should validation
  be skipped, does not count it and warns;
- the threshold: one project vantage point, or **two registered vantage points with different `contributor` and
  different `asn`**. One person with two networks does not reach it, nor two people in one network;
- **registering a vantage point is a pull request of its own, by the owner**, after the owner has some reason to
  believe the contributor is distinct from those already registered. That is the owner's judgement; CI cannot check
  it;
- **a registered label is a fresh one.** Anyone may file measurements under an unregistered label, so someone could
  file them early, with any date, under a label they hope a real contributor will be given. So the pull request that
  registers a label is refused if the base branch already has **any** measurement file under it, in any country
  directory and of any date (`nrcheck authorship`, below): the owner picks a label no file uses yet. Files that the
  registering pull request itself adds under the new label are the owner's, who alone may change the registry.
  `nrcheck validate` also refuses a registry line whose label has files dated before its `since`;
- **a registered entry is immutable**: a pull request that changes any field of an existing line (`contributor`,
  `asn`, `country`, `kind`, `github`, `github_id`, `since`; the `note` aside) is refused, since a new account or
  `since` would hand the label's history to someone else and a new `contributor` or `asn` would count its past files
  again (one person's two labels as "two contributors"). Removing a line is allowed; a fix is a removal and a fresh
  label;
- files under labels not in the registry are fine: they validate and stay in `measurements/` as information, but
  never count and never reach a release.

**The project's own vantage points never publish their AS**: the project's Russian vantage point is a hosting VPS,
whose AS would name the hoster and narrow down the server, so published data calls it only "RU, hosting". A
measurement file under a project label must carry **no `asn` and no `operator`**, and the project's country and
kind; `nrcheck validate` refuses it otherwise. A release names such a vantage point `{kind, country, project: true}`.

**Registered labels are public, so a measurement is bound to its submitter's GitHub account.** «Measurement
authorship», a step of the required check «Go and lists», runs `nrcheck authorship` on every pull request:

- it reads the registry **as the base branch has it** (`git show origin/<base>:data/vantages.yaml`), never the pull
  request's, and runs the base's `nrcheck` (the pull request's only while the base has no `authorship`), so a pull
  request can neither register itself nor change the check that judges it;
- every measurement file the pull request adds, changes or deletes under a registered label (by its name) must come
  from that label's `github_id`; the pull request's author (`github.event.pull_request.user.id`) is passed through
  the environment, never written into the script. Accounts compare by **numeric id, never by login**: a login can be
  renamed and then taken by someone else;
- a pull request that changes `data/vantages.yaml` must come from the repository's owner (`owner.id` of the
  repository in the event, not a name or number in code);
- it compares the pull request's registry (`git show <head>:data/vantages.yaml`) with the base's: a label new in it
  must have no measurement file in the base's tree, and a label in both must be unchanged;
- files under unregistered labels are anyone's;
- on a push to `main` it is skipped.

The binding holds **only while every change reaches `main` through a pull request**, which the `main` ruleset
requires; a bypass of that ruleset is the owner's, and so is the responsibility for what it lets in. A pull request
that changes `.github/workflows/` changes its own checks, and is merged by the owner (CONTRIBUTING.md). The check binds
an account, not a person: whoever holds the owner's token, an agent included, passes as the owner. Whether to add a
CODEOWNERS file on top is the owner's decision.

**A stale check.** The check judges a pull request against the registry of the base as it was when the check ran. If
the owner changes the registry afterwards (registers a label the pull request writes under), a green check is stale.
The ruleset option **"Require branches to be up to date before merging"** on the required checks closes that: a
pull request behind `main` must be updated, and is checked again, before it merges. It is the owner's setting to
apply; this document recommends it and changes nothing.

The per-network dnsprobe-v1 check in the client remains the second line of defence behind all of this.

## 6. What the engines take

Niko's three engines take resolvers differently (checked in Niko's code, 2026-12-05). The format serves all three:

| Engine | Takes | From a release |
|---|---|---|
| dnstt | **one** resolver: `https://…` (DoH), `tls://host` (DoT), `tcp://IP` or `udp://IP` | a `doh` endpoint's `url`; a `dot` endpoint's `host` and `port`, or a bootstrap address of it; an address and `port` of a `tcp` or `udp` endpoint |
| MasterDnsVPN | a **pool** of IP literals: `IPv4[:port]`, `[v6]:port` or bare v6 | the `v4` and `v6` addresses and `port` of `udp` endpoints, across entries |
| slipstream | IP literals only, **at most 4**, each a multipath path: `IPv4[:port]`, `[v6][:port]` or bare v6 | up to 4 addresses of `udp` endpoints, across entries, **leaving out entries whose measured `edns` is below 1206** |

- `dot` and `doh` endpoints serve dnstt only.
- **slipstream needs EDNS ≥ 1206.** The server's QUIC packets, about 900 bytes, come back whole only through a
  resolver that passes an EDNS size of 1206 or more, and slipstream has no TCP to fall back to. So `edns` (§4.1) is a
  field the client relies on: the build keeps it in every summary whose probes saw it.
- **dnstt with bootstrap addresses** (informative): DoT by bootstrap address works today, as `tls://<IP>` with the
  server name set to `host`. DoH with bootstrap needs client work, since dnstt's DoH dial resolves the URL's host
  itself; the format already carries the URL, the host and the addresses.

## 7. Client side (informative)

- The network's own resolvers (DHCP or PCO, and Android's Private DNS) are tried first. A release replaces only Niko's
  hardcoded per-country map, behind them.
- The country comes from the network, never from the language: on Android `networkCountryIso`, then
  `simCountryIso`; on the desktop an explicit country setting. With no country, the client keeps its hardcoded map.
  The device locale is not used: a locale is a language, not a location (a user in Russia on `en_US`, or a Windows
  service running as SYSTEM with `en-US`, would get only `global` entries, which may not carry the tunnel there).
  Entries of that country come first, then its `also`, then `global`.
- With `tier` (§2.4, agreed with the client 2026-12-06) the order is the network's own resolvers (DHCP, PCO), then
  the country's `isp` entries, then its `national` entries, then `global` ones; an absent or unknown `tier` ranks
  after those three, all alike. `also` entries keep their own `tier`. Before any of this, a client drops an entry
  when the nearest of its summaries that carries the flag of the engine in use (`dnstt`, `masterdns` or
  `slipstream`, §4.2) says `false`. Nearest is the same country and vantage `kind` first, then the same country, then
  the same `kind`, then any; the newest among equals, as for `edns`. So a newer failure in the user's country drops
  an entry that worked abroad. An entry none of whose summaries carries that flag is kept, after the entries whose
  nearest flag is `true` in the same tier. Within a tier the measurements rank as below.
- The client keeps its hardcoded map for a country until a release has entries **of that country's own list**.
  `also` does not count: its entries were measured elsewhere, so for kg, kz and uz, with no list of their own yet,
  the hardcoded map stays, and `also` is tried after the country's own entries once there are some.
- Ranking uses the measurements' vantage `kind` (a `mobile` summary from the same country weighs most for a mobile
  network) and the rate (a higher throttling point, or "not reached" at a higher rate, ranks higher). Entries of
  `family` and `rewrites` are excluded (§2.5).
- When a draft is promoted to a curated list, an address of class `subscriber` is not a candidate until a maintainer
  has looked at it: a pool marker alone does not say whose line it is, or whether it is a router.
- Whatever the list says, dnsprobe-v1 decides per network whether a resolver carries the tunnel.

## 8. Delivery and who tags

### 8.1. Delivery (informative)

- **Niko embeds a pinned snapshot**: a pin file in arngory/niko holds the release tag and the SHA-256 of its
  `manifest.json`, bumped in a pull request of its own. Niko's build fetches that release and verifies it with the
  same reader (§3.4) before embedding it. The snapshot is the floor of §3.3.
- Updates are checked **at most once a day**, lazily, only when a list is needed, and **only through a running
  connection** (any profile), never from the device's own address: the lookup itself would show a censor that the
  device looks for tunnel resolvers. With no connection, the embedded snapshot (or the held release) is the answer.
- An update through a DNS tunnel is a background fetch with a time bound; it never blocks Connect.
- The pin in arngory/niko first moves when a release is not empty: an empty release would change nothing.
- Mirroring through the node may come later; not now.
- **Privacy:** the client never reports which resolver it chose beyond the existing kind-only summary. Measurements by
  users are opt-in; how they are submitted is a later question.

### 8.2. The release workflow

Only a release workflow tags, and only after the owner approves the run:

- its job runs in the GitHub environment **`resolvers-release`**, whose required reviewer is the owner alone, with
  "prevent self-review" on and only `main` allowed to deploy;
- every action is pinned by commit SHA, as in `checks.yml`;
- it builds from a commit of `main`: `nrcheck build -o out -epoch <E> -version <N> -built <the commit's time>`, `N`
  one above the highest `r<E>.*` tag (versions need not be consecutive, but are);
- it signs (below), makes the release commit (§1) with `manifest.json`, `manifest.json.<key ID>.minisig`, its copy
  `manifest.json.minisig`, `manifest.json.<ML-DSA key ID>.mldsa65` and `resolvers.json`, checks both signatures against
  `keys/resolvers.pub` and `keys/resolvers.mldsa65.pub`, and pushes only the tag `r<E>.<N>`;
- it pushes the tag with its own GitHub App or token, the bypass actor of §8.3, not with `GITHUB_TOKEN`: a ruleset
  cannot tell one workflow's `GITHUB_TOKEN` from another's.

Two ways to keep the key; the choice is the owner's:

1. **In the environment.** Secrets `RESOLVERS_MINISING_KEY` (the whole minisign secret key file) and
   `RESOLVERS_MINISING_PASSWORD` (its password, or empty; both spelled MINISING, as the owner created them) of `resolvers-release`, as niko-routes' `release.yml` keeps
   its lists key. The job signs with
   `minisign -S -s key -m manifest.json -x manifest.json.<key ID>.minisig -t "niko-resolvers manifest r<E>.<N>"`.
   Every release still waits for the owner's approval.
2. **Offline** (stronger: the key is in no GitHub secret). A first job builds and publishes `manifest.json` and
   `resolvers.json` as the run's artifacts. The owner rebuilds them locally from the same commit with the same
   numbers (the build is deterministic, so the bytes must match), signs `manifest.json` with the same command, and
   gives the `.minisig` to a second job of the run, in `resolvers-release`, which rebuilds, verifies the signature,
   commits it and tags.

The workflow is `.github/workflows/release.yml`, and it keeps the key as way 1 (in the environment). Way 2 is not
built; moving to it is a change of that file.

**How the owner runs a release:**

1. Actions, **Release**, **Run workflow**, on `main` (the only branch it runs from; a run of another is skipped).
   **`force`** is off: tick it only to release lists that are byte-identical to the last release's.
2. The run builds first, in a job without the environment, and then waits for the owner's approval of the job in
   `resolvers-release`: review, **Approve and deploy**. The
   run's author cannot approve it.
3. The steps are `.github/scripts/release.sh`'s:
   - **build**, in the first job, the only one that runs the repository's Go code: the next version `N` (one above the highest `r1.*` tag, or 1); `nrcheck build -epoch 1 -version N
     -built <the commit's time>`; it refuses an empty release (no resolver) and, without `force`, one whose
     `resolvers.json` is byte-identical to the last release's;
   - **sign**, the first in the job with the keys: `manifest.json` with minisign, the prehashed `ED` form, trusted comment `niko-resolvers manifest
     r1.N`, from the two secrets, which only this step sees; it refuses a key that is not `keys/resolvers.pub`'s;
   - **mldsa:** the same file with ML-DSA-65, by raycontrol's `sigtool`, from the secret `RESOLVERS_MLDSA_SEED`, which
     only this step sees; it refuses a seed that is not `keys/resolvers.mldsa65.pub`'s. `sigtool` is built in a job of
     its own, without the environment and its secrets, from a pinned commit, and taken by its SHA-256;
   - **publish:** checks both signatures against `keys/`, makes the release commit (§1) as
     `github-actions[bot]` on a detached HEAD, pushes only the annotated tag `r1.N`, and reads it back: the tag
     peels to that commit, no branch holds it, the signature of the tag's own `manifest.json` verifies.
4. The epoch (1) is fixed in `release.yml`: changing it is a code change, with a new key (§3.3).

Choices where this section was open: the tag is pushed with `RESOLVERS_TAG_TOKEN` of the environment if there is one
(the bypass actor of §8.3, as the text above wants), and with the run's `GITHUB_TOKEN` (`contents: write`, for this
job alone) if not, which works until the ruleset «who creates release tags» is on. The key's password and key are
secrets of the environment, as in way 1; the job fails with a message naming the secret when the key is missing.

**The dry run.** `checks.yml`, job «Release dry run», runs the same steps on every pull request and push to
`main` with keys of epoch 0 made in the job and a bare repository in a temporary directory as the remote
(`.github/scripts/release-dry-run.sh`). It releases twice (`r0.1`, then `r0.2` with `force`) and checks: the same
lists are refused without `force`; the release commit is the built commit plus the five files and nothing else; the
tag is annotated and no branch exists; a key that is not the pinned one, a missing key and an empty release sign
nothing. It has no secret and cannot reach the real repository's tags.

### 8.3. Rulesets for the tags

The owner's to apply; this document changes no setting. Two tag rulesets on `refs/tags/r*`, since a bypass actor
bypasses every rule of its ruleset:

| Ruleset | Rules | Bypass |
|---|---|---|
| release tags are immutable | restrict deletions; restrict updates; block force pushes | none |
| who creates release tags | restrict creations | the release workflow's GitHub App (or token) only |

To remove a false tag (§1), the owner switches the first ruleset off for the deletion and back on.

## 9. Building

`nrcheck build -o DIR -epoch E -version N -built UNIX` validates the checkout as `nrcheck validate` does, then writes
`DIR/resolvers.json` and an unsigned `DIR/manifest.json`. It reads no clock: `built` is given (the built commit's time,
`git show -s --format=%ct`), and the data holds no time, so the same checkout and numbers give the same bytes. `go
test ./internal/release` checks that two builds are byte-identical and canonical, which entries are left out, and
that a `udp` or `tcp` endpoint by name is refused. The build also never writes an endpoint §2.2 lists as refused (no
address, a port outside 1..65535, `dot` without a port, `doh` not over a plain `https://` URL, a non-public address);
`Endpoint.Check` stops it, and `nrcheck validate` refuses the same in the YAML.

CI (`checks.yml`, «Go and lists») runs the build twice on every pull request and push to `main`, with epoch 0, version
1 and the commit's time, and compares the bytes. Nothing it builds is signed or kept.

## 10. Choices made here

Where the design of 2026-12-05 left a point open or met the repository's format:

- An entry's `country` is its **list** (`ru`, …, `global`), not the YAML's `country`, which is the operator's home
  (`us` for Google in the global list). The home is left out.
- `also` was not in the design; it is kept, filtered to the release's entries, so that kg, kz and uz have more than
  `global` behind their own entries once they have some. Until then their hardcoded map is used (§7).
- Endpoints are **merged** by transport and port (host for DoT, URL for DoH), and their YAML notes left out.
- "OK" is a small probe that came back from the node, or a tunnel session that worked; an answer to `example.com`
  alone is not.
- `max_answer` counts TXT bytes, not the whole DNS message.
- The tunnel sessions' file is YAML written by hand: nrcheck runs no tunnel.
- The pace caps of §4.3 (50 queries a second, 15 minutes) are this document's choice; the owner may lower them.
- `tier` (agreed with the client 2026-12-06) is optional in the release and required in the YAML, so
  a maintainer cannot forget it. It is additive: a v1 reader ignores the key, so the format stays `v: 1`.
- `vantage.project` marks the project's own vantage points, so a client can see why an entry passed §4.2.
- Measurements from unregistered vantage points (or not matching the registry) are left out of releases entirely,
  not only out of the threshold, so a self-asserted measurement cannot change a client's ranking either.
- The owner's id for «Measurement authorship» is the repository owner's from the event's repository object (the
  API's own data, delivered with the event), so the job needs no token and no request of its own.
- A file under a project label with another country or kind is refused, like one with an `asn` or `operator`; a file
  under an outside label that disagrees with the registry is only not counted.
