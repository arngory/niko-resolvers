#!/usr/bin/env python3
"""Classify the scanned addresses of the draft lists from answers cached by an earlier, paced run of public lookups
(RIPEstat whois or APNIC RDAP for the inetnum, ipinfo for the PTR, PeeringDB for the AS), and write
countries/<cc>/draft-scanned.yaml and the per-class counts. See README.md, "Draft lists", for the classes and the
rules; this file is the rules in code. It reads the cache only: it makes no request and holds no token.

  classify.py --cache DIR --root CHECKOUT --addrs addrs.tsv --date 2026-12-06 [--as-resolved FILE.json]

addrs.tsv: address, AS number, AS organisation, country, tab-separated.
Run with python3 -I, as everything that reads downloaded data.
"""
import argparse, collections, ipaddress, json, os, re, sys

import yaml

COMMIT = "6047aa832a85852caa6ec7d0c2e071bd823a749e"
URL = f"https://github.com/trickest/resolvers/blob/{COMMIT}/resolvers.txt"
SEEN = "2026-10-16"
NAMES = {"ru": "Russia", "cn": "China", "kz": "Kazakhstan", "kg": "Kyrgyzstan", "uz": "Uzbekistan"}
PERSON = "registry: assigned to a private person"
ENTREPRENEUR = "registry: assigned to an individual entrepreneur"

# PTR labels are split at "-", "_" and digits and compared whole
RESOLVER = {"ns", "dns", "resolver", "resolvers", "resolv", "cache", "caching", "recursor", "rdns", "nameserver",
            "nscache", "ldns", "dnscache"}
# a dynamic or broadband subscriber pool (the owner's rule of 2026-12-06): pppoe, dsl, dhcp, dynamic, ...
SUBSCRIBER = set()  # filled from rules.yaml below
BUSINESS_PTR = {"business", "b2b", "corp", "corporate", "biz", "enterprise"}
HOSTING_WORDS = {"vps", "vds", "hosting", "cloud", "dedic", "dedicated", "colo", "colocation", "server", "servers",
                 "srv", "datacenter"}
INFRA_PTR = {"gw", "gateway", "core", "border", "edge", "router", "rtr", "bras", "backbone", "uplink", "peering",
             "transit", "bgp", "agg", "loopback", "mgmt"}
INFRA_REG = re.compile(r"(?i)\b(backbone|infrastructure|core network|loopback|management|transit|peering|uplink)\b")
HOSTING_REG = re.compile(r"(?i)\b(hosting|vps|vds|data ?cent(er|re)|cloud|colocation|dedicated servers?)\b")
DNS_REG = re.compile(r"(?i)\b(dns|resolvers?|name ?servers?)\b")
BUSINESS_REG = re.compile(r"(?i)\b(b2b|business|corporate (customers|clients)|legal (customers|entities|persons)|юр\w* лиц)\b")
LEGAL = re.compile(r"(?i)\b(ooo|llc|ltd|limited|jsc|ojsc|cjsc|pjsc|zao|oao|ao|npo|gup|mup|fgup|fgbu|fgbou|company|"
                   r"corporation|corp|inc|gmbh|co\.|llp|plc|bank|university|institute|college|school|hospital|"
                   r"administration|municipal|enterprise|association|cooperative|partnership|foundation|"
                   r"ооо|зао|оао|пао|ао|нпо|гуп|муп|фгуп|общество|компания|банк|университет|институт)\b")
ENTREPRENEUR_REG = re.compile(r"(?i)(individual entrepreneur|private entrepreneur|sole proprietor|^(pe|fop|ie|ip|ип|чп)[\s_-]|"
                              r"[\s_-](pe|fop|ие|ип)$|^ip[a-z]{5,}$)")
PERSON_REG = re.compile(r"(?i)(private person|private individual|natural person|individual person|^individual$|"
                        r"физическое лицо|частное лицо)")
PATRONYMIC = re.compile(r"(?i)[^\W\d_](ovich|evich|ovna|evna|ichna|ович|евич|овна|евна|ична|ьич)(\W|$)")
RULES = yaml.safe_load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "internal", "lists", "rules.yaml")))
FIRST_NAMES = set(RULES["first_names"])
SUBSCRIBER |= set(RULES["subscriber_tokens"])
POSSESSIVE = re.compile(RULES["possessive_pattern"])
ENTREPRENEUR_RE = re.compile(RULES["entrepreneur_pattern"])
REDACTED_PTR = "ptr: names a person (redacted)"


def letter_tokens(text):
    return re.findall(r"[^\W\d_]+", text.lower())


def looks_like_person(field, text):
    """the same check as lists.LooksLikePerson in Go: the two read internal/lists/rules.yaml"""
    if text in (PERSON, ENTREPRENEUR, REDACTED_PTR):
        return False
    toks = letter_tokens(text)
    company = any(t in RULES["legal_forms"] for t in toks)
    for t in toks:
        if t in FIRST_NAMES and not company:
            return True
        if any(t.endswith(suf) and len(t) > len(suf) for suf in RULES["patronymic_suffixes"]):
            return True
    if POSSESSIVE.search(text):
        return True
    if field == "ptr":
        labels = text.lower().split(".")
        labels = labels[:-2] if len(labels) > 2 else labels
        for label in labels:
            for part in re.split(r"[-_]", label):
                w = "".join(re.findall(r"[^\W\d_]", part))
                if len(w) >= 6 and w not in RULES["surname_stoplist"] and any(w.endswith(suf) for suf in RULES["surname_suffixes"]):
                    return True
    elif field in ("netname", "descr", "org", "name", "as_org", "notes") and ENTREPRENEUR_RE.search(text):
        return True
    return False


def subscriber_indicator(text):
    low = text.lower()
    if any(p in low for p in RULES["subscriber_phrases"]):
        return True
    return any(t in RULES["subscriber_tokens"] or any(t.startswith(p) for p in RULES["subscriber_prefixes"])
               for t in letter_tokens(text))


STATUS_ASSIGNED = {"ASSIGNED PA", "ASSIGNED PI", "ASSIGNED", "ASSIGNED NON-PORTABLE", "ASSIGNED PORTABLE", "SUB-ALLOCATED PA"}
GENERIC = {"telecom", "network", "networks", "internet", "limited", "liability", "company", "joint", "stock", "public",
           "russia", "russian", "moscow", "communications", "communication", "services", "service", "group", "holding",
           "online", "systems", "technologies", "technology", "city", "regional", "branch", "center", "centre",
           "kazakhstan", "uzbekistan", "kyrgyzstan", "china", "information", "data", "digital", "media", "closed",
           "open", "private", "state", "unitary", "enterprise", "federal", "institution", "budgetary"}


def tokens(s):
    return [t for t in re.split(r"[^a-z]+", s.lower()) if t]


def ptr_tokens(ptr):
    """the words of a PTR's host labels, whole and without digits (b2b, ns2 and ns); the registrable domain (the last
    two labels) is the holder's name, not a description of the address, and is left out"""
    out = set()
    for label in ptr.lower().split(".")[:-2]:
        for part in re.split(r"[-_]", label):
            out.add(part)
            out.add(re.sub(r"\d+", "", part))
    out.discard("")
    return out


def words(s):
    return {w for w in tokens(s) if len(w) >= 4 and w not in GENERIC}


def size(inetnum):
    """how many addresses an inetnum has (0 when it cannot be read)"""
    try:
        if "/" in inetnum:
            return ipaddress.ip_network(inetnum, strict=False).num_addresses
        a, b = [x.strip() for x in inetnum.split("-")]
        return int(ipaddress.ip_address(b)) - int(ipaddress.ip_address(a)) + 1
    except ValueError:
        return 0


def owned(ptr, texts):
    """does the PTR's domain name the holder? A domain label is compared with the registry's and the AS's words, both
    ways, letters only: ertelecom with ER-Telecom Holding."""
    labels = ptr.lower().split(".")
    dom = labels[1:-1] if len(labels) > 2 else labels[:-1]
    flat = re.sub(r"[^a-z]", "", " ".join(texts).lower())
    ws = words(" ".join(texts))
    for lab in dom:
        for part in re.split(r"[-_]", lab):
            part = re.sub(r"[^a-z]", "", part)
            if len(part) >= 4 and part not in GENERIC and part not in SUBSCRIBER and part not in {"static", "business", "access", "client", "clients"}:
                if part in flat or any(w in part for w in ws):
                    return True
    return False


def clean(v, n=200):
    v = re.sub(r"[\x00-\x1f\x7f]", " ", v)
    v = re.sub(r"\s+", " ", v).strip()
    return v if len(v) <= n else v[: n - 1] + "…"


def lookup(cache, ip, cc):
    """The registry's view of an address: the inetnum (range, netname, descr, status), from the cache."""
    sub = "rdap" if cc == "cn" else "ripe"
    p = f"{cache}/{sub}/{ip}.json"
    if not os.path.exists(p):
        return None
    d = json.load(open(p))
    if sub == "ripe":
        for rec in d["data"]["records"]:
            kv = [(k["key"], k["value"]) for k in rec]
            if any(k in ("inetnum", "inet6num") for k, _ in kv):
                g = lambda key: [v for k, v in kv if k == key and v]
                return {"src": "ripe-db", "inetnum": (g("inetnum") + g("inet6num"))[0], "netname": (g("netname") or [""])[0],
                        "descr": g("descr"), "status": (g("status") or [""])[0]}
        return {"src": "ripe-db", "inetnum": "", "netname": "", "descr": [], "status": ""}
    descr = [x for r in d.get("remarks", []) for x in r.get("description", [])]
    return {"src": "apnic-rdap", "inetnum": f'{d.get("startAddress", "")} - {d.get("endAddress", "")}',
            "netname": d.get("name", ""), "descr": descr, "status": (d.get("type") or "").upper()}


def redact(field, text):
    """(text for the evidence, what the registry text is): a natural person's name is never copied"""
    if ENTREPRENEUR_RE.search(text) and field in ("netname", "descr"):
        return ENTREPRENEUR, "entrepreneur"
    if PERSON_REG.search(text) or looks_like_person(field, text):
        return PERSON, "person"
    return text, ""


def is_subscriber_token(t):
    return t in SUBSCRIBER or any(t.startswith(p) for p in RULES["subscriber_prefixes"])


def _classify(row, reg, ptr, org, kinds, pdb, date):
    ip, asn, as_org, cc = row
    asn = int(asn)
    ak = kinds.get(asn, {})
    hint = ak.get("kind", "unknown")
    ev = []
    add = lambda src, field, value: ev.append({"source": src, "field": field, "value": clean(value), "date": date})
    # what the registry says. A person or an entrepreneur in any line of a record means the whole record is
    # withheld: every descr line and the netname are replaced by one placeholder (a surname may be in any of them)
    reg_person = reg_ie = False
    if ak.get("person") and reg:  # the AS's holder is a natural person or an entrepreneur: its name is everywhere
        if ENTREPRENEUR_RE.search(as_org):
            reg_ie = True
        else:
            reg_person = True
    descr_shown = []
    if reg:
        for d in reg["descr"]:
            _, kind = redact("descr", d)
            reg_person |= kind == "person"
            reg_ie |= kind == "entrepreneur"
        _, nn_kind = redact("netname", reg["netname"])
        reg_person |= nn_kind == "person"
        reg_ie |= nn_kind == "entrepreneur"
        if reg_person:
            descr_shown = [PERSON]
        elif reg_ie:
            descr_shown = [ENTREPRENEUR]
        else:
            descr_shown = list(reg["descr"])
    netname_shown = bool(reg) and not (reg_person or reg_ie)
    ptr_shown = REDACTED_PTR if ptr and looks_like_person("ptr", ptr) else ptr
    own = set()
    if reg:
        text = "" if (reg_person or reg_ie) else " ".join(reg["descr"] + [reg["netname"]])
        own = words(text) & words(as_org + " " + ak.get("name", ""))
    ptoks = ptr_tokens(ptr) if ptr else set()

    def facts(lead):
        """the registry's facts, then the PTR when it is what decides: a host name may carry anyone's name"""
        out = []
        if reg:
            if reg["inetnum"]:
                out.append(("inetnum", reg["inetnum"]))
            if reg["netname"] and netname_shown:
                out.append(("netname", reg["netname"]))
            for t in dict.fromkeys(descr_shown[:3]):
                out.append(("descr", t))
            if reg["status"]:
                out.append(("status", reg["status"]))
        if ptr and lead == "ptr":
            out.append(("ptr", ptr_shown))
        return out

    def done(cls, *extra, lead=""):
        ev.clear()
        for src, field, value in extra:
            add(src, field, value)
        for field, value in facts(lead):
            if any(e["field"] == field and e["value"] == clean(value) for e in ev):
                continue
            add(reg["src"] if (reg and field != "ptr") else "ipinfo", field, value)
        ev.sort(key=lambda e: e["field"] != lead)  # stable: the deciding fact first
        return cls, list(ev)

    isp_like = hint in ("isp", "isp-infra") or pdb in ("Cable/DSL/ISP", "NSP")
    texts = [as_org, ak.get("name", "")] + ([reg["netname"]] + reg["descr"] if reg else [])
    ptr_own = bool(ptr) and owned(ptr, texts)
    # a registrable domain that is itself a DNS service's name: dns.yandex.ru, 114dns.com
    dns_domain = bool(ptr) and any("dns" in lab for lab in ptr.split(".")[1:-1])

    # 1. the provider's own DNS service
    if (ptoks & RESOLVER and ptr_own) or dns_domain:
        return done("isp-resolver", lead="ptr")
    if reg and DNS_REG.search(" ".join([reg["netname"]] + reg["descr"])) and isp_like:
        return done("isp-resolver", lead="descr")
    # 2. a router or backbone address by its name
    if ptoks & INFRA_PTR and not any(is_subscriber_token(t) for t in ptoks) and ptr_own:
        return done("isp-infra", lead="ptr")
    # 3. assigned to a company or an individual entrepreneur
    if reg_ie:
        return done("business")
    if ptoks & BUSINESS_PTR:
        return done("business", lead="ptr")
    if reg and BUSINESS_REG.search(" ".join([reg["netname"]] + reg["descr"])):
        return done("business", lead="descr")
    if reg and reg["status"] in STATUS_ASSIGNED and reg["descr"] and not reg_person:
        d0 = reg["descr"][0]
        # a small assignment to a company that is not the AS's holder; a big one is the provider's own (or a branch's)
        if LEGAL.search(d0) and not own and 0 < size(reg["inetnum"]) <= 64 and not re.search(r"(?i)branch|filial", d0):
            return done("business", lead="descr")
    # provider-independent space goes to organisations, never to a person's line
    if reg and reg["status"] in {"ASSIGNED PI", "ASSIGNED ANYCAST"} and not reg_person:
        return done("business", lead="status")
    if ENTREPRENEUR_REG.search(as_org) and not reg_person:
        return done("business", ("as-kinds", "name", "an individual entrepreneur's AS"))
    # 4. a server
    if ptoks & HOSTING_WORDS:
        return done("hosting", lead="ptr")
    if reg and HOSTING_REG.search(" ".join([reg["netname"]] + reg["descr"])):
        return done("hosting", lead="descr")
    if hint == "hosting":
        return done("hosting", ("as-kinds", "kind", "hosting"))
    # 5. a subscriber line or pool, with evidence. Not who the subscriber is: a proven natural person's line would be
    # cpe, which is never listed
    # a person's assignment is a subscriber's line only when it is small and the AS is not that person's own: a person
    # who runs a small ISP holds its whole pool
    if reg_person:
        return done("subscriber", lead="descr")
    if any(is_subscriber_token(t) for t in ptoks):
        return done("subscriber", lead="ptr")
    # 6. the AS is a backbone or transit network, as the maintainers read it
    if hint == "isp-infra" and ak.get("note") and "backbone" in ak["note"]:
        return done("isp-infra", ("as-kinds", "kind", "isp-infra: " + ak["note"]))
    if ptoks & RESOLVER:
        return done("unknown", lead="ptr")  # a name server of someone else, in this network
    return done("unknown")


def classify(row, reg, ptr, org, kinds, pdb, date):
    """_classify, then the validator's fail-closed rule: a listed class whose evidence shows a subscriber pool is
    subscriber, unless a stronger named fact backs it (an isp-resolver or isp-infra with a PTR; a business that says legal,
    business, b2b or corporate). lists.subscriberPool is the same rule in Go."""
    cls, ev = _classify(row, reg, ptr, org, kinds, pdb, date)
    if cls == "subscriber":
        return cls, ev
    if cls in ("isp-resolver", "isp-infra") and any(e["field"] == "ptr" for e in ev):
        return cls, ev
    if cls == "business" and any(t in RULES["business_markers"] for e in ev for t in letter_tokens(e["value"])):
        return cls, ev
    if any(subscriber_indicator(e["value"]) for e in ev):
        return "subscriber", ev
    return cls, ev


def load_kinds(root):
    t = yaml.safe_load(open(f"{root}/data/as-kinds.yaml"))
    return {e["asn"]: e for e in t}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True)
    ap.add_argument("--root", required=True)
    ap.add_argument("--addrs", required=True)
    ap.add_argument("--date", required=True)
    ap.add_argument("--out-table", help="write every address with its class as TSV here")
    a = ap.parse_args()
    kinds = load_kinds(a.root)
    rows = [l.rstrip("\n").split("\t") for l in open(a.addrs)]
    counts = collections.defaultdict(collections.Counter)
    drafts = collections.defaultdict(list)
    table = []
    special = {"91.240.86.14": "Users report it working on MegaFon in Nizhny Novgorod for months, then dead, then working for another (ntc.party topic 23730, posts 21, 30 and 31, 2026-05 to 2026-10). The same AS as Comss.one's addresses."}
    missing = 0
    for row in rows:
        ip, asn, as_org, cc = row
        asn = int(asn)
        if asn == 0:
            counts[cc]["no AS"] += 1
            continue
        ak = kinds.get(asn, {})
        if ak.get("state"):
            counts[cc]["state"] += 1
            continue
        reg = lookup(a.cache, ip, cc)
        if reg is None:
            missing += 1
        ii = os.path.join(a.cache, "ipinfo", ip + ".json")
        info = json.load(open(ii)) if os.path.exists(ii) else {}
        ptr = (info.get("hostname") or "").strip().lower()
        pdb = ak.get("peeringdb", "")
        cls, ev = classify(row, reg, ptr, info.get("org", ""), kinds, pdb, a.date)
        counts[cc][cls] += 1
        table.append((cc, ip, asn, cls, ";".join(f'{e["field"]}={e["value"]}' for e in ev)))
        shown_org = ak["name"] if ak.get("person") else as_org
        drafts[cc].append((asn, ipaddress.ip_address(ip), ip, shown_org, cls, ev))
    if missing:
        print("addresses without a registry answer:", missing, file=sys.stderr)
    q = lambda s: json.dumps(s, ensure_ascii=False)
    for cc in NAMES:
        path = f"{a.root}/countries/{cc}/draft-scanned.yaml"
        ds = sorted(drafts[cc], key=lambda r: (r[0], r[1]))
        if not ds:
            if os.path.exists(path):
                os.remove(path)
            continue
        y = [f"# Open resolvers in {NAMES[cc]} that a scanner found: DRAFTS, not services. README.md («Draft lists») says why",
             "# they are apart: an open resolver found by scanning is often someone's misconfigured machine, they die and",
             "# change often, and some may be honeypots. nrcheck takes a draft only with -include-draft and its -id.",
             f"# From trickest/resolvers (MIT) at commit {COMMIT[:12]} ({SEEN}); country and AS by DB-IP Lite. Every address",
             "# is here with the class its evidence gives, except those of state bodies. Class subscriber means the evidence",
             "# shows a subscriber line or pool, not who the subscriber is. An AS's kind (data/as-kinds.yaml) never drops an address. The evidence",
             "# is quoted from RIPE DB or APNIC (the inetnum), ipinfo (the PTR) and data/as-kinds.yaml, read on the date",
             "# it gives. One line per address, by AS number.",
             f"country: {cc}", "status: draft", "resolvers:"]
        first = True
        for asn, _a, ip, org, cls, ev in ds:
            src = (f"&trickest {{type: scanner, name: trickest/resolvers, url: {URL}, commit: {COMMIT}, seen: {SEEN}}}"
                   if first else "*trickest")
            first = False
            e = ", ".join("{source: %s, field: %s, value: %s, date: %s}" % (x["source"], x["field"], q(x["value"]), x["date"]) for x in ev)
            line = (f"  - {{id: d-{ip.replace('.', '-').replace(':', '-')}, address: {q(ip)}, asn: {asn}, as_org: {q(org)}, "
                    f"class: {cls}, evidence: [{e}], status: draft, source: {src}")
            if ip in special:
                line += f", notes: {q(special[ip])}"
            y.append(line + "}")
        open(path, "w").write("\n".join(y) + "\n")
    if a.out_table:
        with open(a.out_table, "w") as f:
            for r in table:
                f.write("\t".join(map(str, r)) + "\n")
    print(json.dumps({cc: dict(counts[cc]) for cc in NAMES}, indent=1))


if __name__ == "__main__":
    main()
