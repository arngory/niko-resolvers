package dnsprobe

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// dnsprobe-v1 §7 vectors, the same as Niko's and niko-server's
func TestVectors(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	var nonce [8]byte
	for i := range nonce {
		nonce[i] = 0xa0 + byte(i)
	}
	label, q := Label(key, "T.Example.com.", 29000000, nonce, false)
	if label != "aeaadoubicqkdivduss2nj2inuqqx7vwla4ifvi" {
		t.Fatalf("label %s", label)
	}
	req := new(dns.Msg)
	req.SetQuestion("AEaadoubicqkdivduss2nj2inuqqx7vwla4ifvi.t.example.com.", dns.TypeTXT)
	n := [8]byte{0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7}
	resp := Answer(key, "t.example.com", req, netip.MustParseAddr("198.51.100.7"), 1232, n)
	if resp == nil {
		t.Fatal("the vector's label is not taken as a probe")
	}
	packed, _ := resp.Pack()
	var back dns.Msg
	if err := back.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	data, err := TXTData(back.Answer[0].(*dns.TXT))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(data); got !=
		"b0b1b2b3b4b5b6b708ef7fc6424b785eb4b2e7c0d6b7839339c69f34cd0f9e0484c8f8e7ff8479a7990d11" {
		t.Fatalf("answer %s", got)
	}
	r := Query{q: q}.Read(key, &back)
	if r.Outcome != "ok" || r.EDNS != 1232 || !r.Case || r.From != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("read %+v", r)
	}
	// a resolver flipping a bit of what the node saw: the token no longer holds
	sealed := append([]byte{}, data[8:]...)
	sealed[17] ^= 1
	if p := Crypt(key, q, data[:8], sealed); hmac.Equal(p[:16], Token(key, q, p[16:smallPlain])) {
		t.Fatal("a changed EDNS size passed")
	}
}

func TestLargeAndSmall(t *testing.T) {
	key := make([]byte, 32)
	key[0] = 7
	from := netip.MustParseAddr("2001:db8::53")
	for _, tc := range []struct {
		edns int
		want string
	}{{1232, "ok"}, {512, "small"}} {
		qr := NewQuery(key, "t.example.com.", true, time.Now())
		resp := Answer(key, "t.example.com", qr.Msg, from, tc.edns, [8]byte{1})
		packed, _ := resp.Pack()
		var back dns.Msg
		back.Unpack(packed)
		if r := qr.Read(key, &back); r.Outcome != tc.want || r.EDNS != tc.edns || r.From != from {
			t.Errorf("edns %d: %+v, want %s", tc.edns, r, tc.want)
		}
		// another key: not the node's answer
		other := make([]byte, 32)
		if r := qr.Read(other, &back); r.Outcome != "unclear" {
			t.Errorf("another key read %+v", r)
		}
	}
}

func TestParseKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(250 - i)
	}
	for _, s := range []string{
		base64.RawURLEncoding.EncodeToString(key), base64.URLEncoding.EncodeToString(key) + "\n",
		base64.StdEncoding.EncodeToString(key),
	} {
		k, err := ParseKey(s)
		if err != nil || !hmac.Equal(k, key) {
			t.Errorf("%q: %x %v", strings.TrimSpace(s), k, err)
		}
	}
	if _, err := ParseKey("c2hvcnQ"); err == nil {
		t.Error("a short key passed")
	}
}
