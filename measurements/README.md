# Results

English below. Здесь результаты прогонов `nrcheck check`: `<cc>/<дата>-<метка>.jsonl` и сводка `.md` к нему, по
каталогу на страну, откуда сделан прогон. Как прислать свои — [CONTRIBUTING.md](../CONTRIBUTING.md).

Results of `nrcheck check` runs, one directory per country the run was made from: `<cc>/<date>-<label>.jsonl` and its
`.md` summary; and of tunnel sessions, `<cc>/<date>-<label>.tunnel.yaml`. So far: `ru/2026-12-05-ru-hosting-1`, the project's own vantage point. A release
([docs/RELEASES.md](../docs/RELEASES.md) §4) summarizes both per entry and vantage point.

## The run file

One JSON object per line, in this order:

| `type` | Fields | How many |
|---|---|---|
| `run` | `schema` (1), `tool`, `tool_version`, `date`, `started`; `vantage`: `country`, `kind` (`hosting`, `mobile`, `wired`), `label`, optional `operator` and `asn`; `options`: transports, liveness name, whether a zone, dnsprobe, drafts and explicit addresses were used, how exits are written, the pace | 1, first |
| `control` | `check` (`opendns-which`, `chaos-id-server`), `transport`, `status`, `rcode`, `rtt_ms`, `intercepted`, `answer` (cut to 64 characters, addresses replaced) | 0 or 4 |
| `result` | `list`, `id`, `transport`, `endpoint`, `check` (`liveness`, `exit-akamai`, `exit-google`, `tunnel-100`, `tunnel-250`, `probe-small`, `probe-large`), `status`, `rcode`, `rtt_ms`, `answers`, `txt_bytes`, `http`, `exit`, `exit_asn`, `exit_as`, `redacted`, `ecs`, `edns`, `case0x20`, `probe` | per query |
| `endpoint` | `list`, `id`, `transport`, `endpoint`, `queries`, `stopped` (`timeouts`, `budget`, `interrupted`) | one after each endpoint's results |
| `end` | `finished`, `queries`, `interrupted` | 1, last |

- `status` is one of `ok`, `timeout`, `refused`, `reset`, `unreachable`, `tls`, `http`, `malformed`, `mismatch`,
  `resolve`, `error`: never an error's text.
- `list` is `<cc>`, `global`, `<cc>-draft` or `addr` (an address given with `-addr`, `id` `addr-N`; a private one is
  written `udp://private`).
- `exit` is the resolver's outgoing address as `whoami.akamai.net`, `o-o.myaddr.l.google.com` or the dnsprobe node
  saw it. `redacted: submitter` means it was the submitter's own and is not written.
- `ecs: true` means Google saw a client subnet from the resolver; the subnet is never written.
- `probe`: `ok` (the node's answer, of the size asked), `small` (a large probe answered small: the resolver gave the
  node an EDNS size under 1206), `unclear` (an answer not from the node: the resolver answers the zone itself, or the
  key is stale). See dnsprobe-v1 §6.

`nrcheck validate` checks every file here: the format, the file's name against its header, that every entry and
endpoint is one of the lists, that no address is anywhere but in an `endpoint` of the lists or an `exit`, and that the
`.md` is what `nrcheck summarize` writes.

## The tunnel file

What real tunnel sessions through entries of the lists did from one vantage point on one day. `nrcheck` runs no
tunnel: the person who ran the sessions writes this file by hand, next to the run of the same date and label if
there is one (then the vantage must be the same).

```yaml
schema: 1
date: 2026-12-05                  # UTC
vantage:                          # as in a run: country (the directory), kind, label (the file name), optional
  country: ru                     #   operator and asn; never an address
  kind: mobile
  label: t2-spb
  operator: T2
  asn: 12958
sessions:
  - entry: ru/yandex-basic        # <list>/<id> of a curated list; never a draft or an -addr address
    endpoint: udp://77.88.8.8:53  # optional: one of the entry's endpoints, as nrcheck labels them
    engine: dnstt                 # dnstt | masterdns | slipstream
    ok: true                      # the tunnel carried data both ways
    minutes: 10                   # 1 to 15
    rate_qps: 20                  # optional: the highest steady rate of queries a second to the resolver, at most 50
    throttled: true               # optional: throttling began at rate_qps; without it, not reached at rate_qps
    note: pages loaded; answers slowed after a minute   # optional, up to 200 characters, no address
```

A file under a registered label (`data/vantages.yaml`) is accepted only from a pull request by that label's account
(`github_id`); CI checks it. Its date and label are its name's: a file that says otherwise inside is refused. A
measurement dated before its label's `since` does not count. A file under one of the project's labels (`contributor: project`) also has no `asn` and no
`operator`. A file under a label that is not
registered is fine: it stays here as information but never counts towards a release.

A session is a real use of the tunnel at a modest rate, **never a flood**: at most 50 queries a second to one resolver
address and 15 minutes, one session at a time through one resolver (docs/RELEASES.md §4.3). `nrcheck validate` checks
the format, the name, the entries and endpoints, the caps and that no address is in the file but an endpoint's.

## What a release takes from them

Per entry and per `<date>-<label>`, the release's summary (docs/RELEASES.md §4.1):

| Summary key | From |
|---|---|
| `vantage` | only for a vantage point registered in `data/vantages.yaml` with the same country and kind (and AS, for an outside one): `kind`, `country`, and the registry's `asn`, or `project: true` and no AS for the project's own; never the label, operator or contributor |
| `probe_small`, `probe_large`, `max_answer`, `edns`, `case0x20` | the run's `probe-small` and `probe-large` results (`probe`, `txt_bytes`, `edns`, `case0x20`) |
| `udp`, `tcp` | whether a query of the run over that transport got an answer |
| `intercepted` | the run's `control` lines |
| `dnstt`, `masterdns`, `slipstream`, `rate_qps`, `throttled` | the tunnel file's sessions |
