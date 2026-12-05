# Results

English below. Здесь результаты прогонов `nrcheck check`: `<cc>/<дата>-<метка>.jsonl` и сводка `.md` к нему, по
каталогу на страну, откуда сделан прогон. Как прислать свои — [CONTRIBUTING.md](../CONTRIBUTING.md).

Results of `nrcheck check` runs, one directory per country the run was made from: `<cc>/<date>-<label>.jsonl` and its
`.md` summary. None yet.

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
