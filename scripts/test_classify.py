"""Checks that scripts/classify.py and internal/lists (Go) read the same rules the same way: the cases are those of
TestLooksLikePerson and TestSubscriberIndicator in internal/lists/lists_test.go.   python3 -I scripts/test_classify.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classify as c

PERSON_CASES = [
    ("descr", "Ivanov Ivan Ivanovich", True), ("descr", "Сидоров Пётр Иванович", True), ("descr", "Sergey", True),
    ("descr", "LTD Darya", False), ("descr", "Petrov's PPPoE clients", True), ("netname", "IPZARIPOVAEV", True),
    ("descr", "PE Something", True), ("descr", "ИП Что-то", True), ("ptr", "ivanov-home.isp.example", True),
    ("ptr", "ip-146.94.67.185.in-addr.arpa", False), ("ptr", "pppoe-109.234.12.165.gaztelecom.ru", False),
    ("ptr", "ns1.example.test", False), ("descr", c.PERSON, False), ("descr", "JSC Rostelecom, Penza branch", False),
]
SUBSCRIBER_CASES = {
    "pppoe-1.example": True, "ADSL": True, "xDSL dynamic pools": True, "DHCP": True, "broadband customers": True,
    "FTTB pool": True, "ftth": True, "Abonent pool": True, "пул абонентов": True, "home users": True, "private person": True,
    "FTTBEE-STATIC": False, "DSLAMS": False, "Yandex enterprise network": False, "UZTELECOM": False,
}

def ev(*vals):
    return [{"source": "ripe-db", "field": "descr", "value": v, "date": "2026-12-06"} for v in vals]


bad = 0
# the fail-closed rule (internal/lists subscriberPool): pool evidence makes the class subscriber, whatever it was,
# unless a stronger fact backs it; a cpe from the rules never comes out of classify either
orig = c._classify
for inner, vals, want in [
    ("unknown", ["PPPOE-POOL"], "subscriber"), ("hosting", ["xDSL customers"], "subscriber"),
    ("subscriber", ["PPPOE-POOL"], "subscriber"), ("unknown", ["EXAMPLE"], "unknown"),
    ("business", ["FTTB-Moscow-Legal-POOL"], "business"),
]:
    c._classify = lambda *a, inner=inner, vals=vals: (inner, ev(*vals))
    got = c.classify(None, None, "", "", {}, "", "2026-12-06")[0]
    if got != want:
        print("classify", inner, vals, got, want); bad += 1
c._classify = lambda *a: ("isp-resolver", ev("PPPOE-POOL") + [{"source": "ipinfo", "field": "ptr", "value": "ns1.example.test", "date": "d"}])
if c.classify(None, None, "", "", {}, "", "d")[0] != "isp-resolver":
    print("classify isp-resolver with a PTR"); bad += 1
c._classify = orig
for f, t, want in PERSON_CASES:
    if c.looks_like_person(f, t) != want:
        print("person", f, t, want); bad += 1
for t, want in SUBSCRIBER_CASES.items():
    if c.subscriber_indicator(t) != want:
        print("subscriber", t, want); bad += 1
sys.exit(1 if bad else 0)
