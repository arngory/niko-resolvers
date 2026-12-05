// Copyright (C) 2026 arngory
//
// Taken from Niko's libcore/dnsprobe (https://github.com/arngory/niko, GPL-3.0-or-later): the label, the token, the
// cipher and the reading of the answer. The exchange itself is nrcheck's (internal/check), so that every query goes
// through its pace.

// Package dnsprobe builds and reads a probe of raycontrol's dnsprobe-v1: one TXT query in a tunnel's zone with a
// label the node's front answers itself, MAC'd with the zone's probe key. The answer says whether the resolver brings
// the zone's queries to the node, whether it passes a large answer, and what the node saw of the resolver (its EDNS
// size, 0x20, its address).
package dnsprobe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	version   = 1
	labelSize = 24
	// EDNS asks for this much: the node sends a large answer (up to 1232 bytes on the wire) from 1206 on
	EDNSSize = 1232
	// the answer's plaintext (§4): token 16, EDNS 2, 0x20 1, the resolver's address 16; a large one zeros to 900
	smallPlain = 35
	largePlain = 900
	// the answer's nonce before the ciphertext, new in every answer
	answerNonce = 8
	// KeySize is the probe key's length
	KeySize = 32
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Label is the query label for zone at minute with nonce (dnsprobe-v1 §3), and its 24 bytes.
func Label(key []byte, zone string, minute uint32, nonce [8]byte, large bool) (string, []byte) {
	q := make([]byte, 14, labelSize)
	q[0] = version
	if large {
		q[1] = 1
	}
	binary.BigEndian.PutUint32(q[2:6], minute)
	copy(q[6:14], nonce[:])
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dnsprobe-v1 q"))
	mac.Write([]byte(NormalZone(zone)))
	mac.Write(q)
	q = append(q, mac.Sum(nil)[:10]...)
	return strings.ToLower(b32.EncodeToString(q)), q
}

// Token is the first 16 bytes of the answer's plaintext for the label's bytes q (§4), over what the node saw of the
// resolver (the plaintext's bytes 16-34): a resolver cannot change them unseen.
func Token(key, q, seen []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("dnsprobe-v1 a"))
	mac.Write(q)
	mac.Write(seen)
	return mac.Sum(nil)[:16]
}

// Crypt encrypts or decrypts the answer's plaintext for the label's bytes q under the answer's nonce n (§4): XOR with
// the blocks HMAC-SHA256(Ke, q || n || uint32_be(i)), Ke = HMAC-SHA256(key, "dnsprobe-v1 e").
func Crypt(key, q, n, data []byte) []byte {
	ke := hmac.New(sha256.New, key)
	ke.Write([]byte("dnsprobe-v1 e"))
	stream := hmac.New(sha256.New, ke.Sum(nil))
	out := make([]byte, len(data))
	var block []byte
	for i := range data {
		if i%sha256.Size == 0 {
			stream.Reset()
			stream.Write(q)
			stream.Write(n)
			stream.Write(binary.BigEndian.AppendUint32(nil, uint32(i/sha256.Size)))
			block = stream.Sum(block[:0])
		}
		out[i] = data[i] ^ block[i%sha256.Size]
	}
	return out
}

// NormalZone is the zone as the MAC takes it: lower case, no final dot.
func NormalZone(zone string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

// ParseKey reads a probe key as a subscription carries it (base64url without padding, §2); standard base64 and
// padding are taken too.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if k, err := enc.DecodeString(s); err == nil && len(k) == KeySize {
			return k, nil
		}
	}
	return nil, errors.New("the probe key is not 32 bytes in base64")
}

// Query is one probe query: the message to send and what reading its answer needs.
type Query struct {
	Msg   *dns.Msg
	q     []byte
	large bool
}

// NewQuery builds a probe query for zone (small, or large) at now.
func NewQuery(key []byte, zone string, large bool, now time.Time) Query {
	var nonce [8]byte
	rand.Read(nonce[:])
	label, q := Label(key, zone, uint32(now.Unix()/60), nonce, large)
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(label+"."+NormalZone(zone)), dns.TypeTXT)
	m.RecursionDesired = true
	m.SetEdns0(EDNSSize, false)
	return Query{Msg: m, q: q, large: large}
}

// Result of reading an answer.
type Result struct {
	// Outcome: "ok" (the node's answer, of the size asked), "small" (a large probe answered small: the resolver told
	// the node a smaller EDNS), "unclear" (an answer, not the node's: the resolver answers the zone itself, or the key
	// is stale)
	Outcome string
	EDNS    int
	Case    bool
	From    netip.Addr
}

// Read checks resp against the query (the caller has checked its ID and question).
func (qr Query) Read(key []byte, resp *dns.Msg) Result {
	for _, rr := range resp.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		data, err := TXTData(txt)
		if err != nil || len(data) < answerNonce+smallPlain {
			continue
		}
		// the plaintext is the first 35 bytes, or 900 for a large answer; a sealed zone pads the answer past it
		plain := smallPlain
		if qr.large && len(data) >= answerNonce+largePlain {
			plain = largePlain
		}
		p := Crypt(key, qr.q, data[:answerNonce], data[answerNonce:answerNonce+plain])
		if !hmac.Equal(p[:16], Token(key, qr.q, p[16:smallPlain])) {
			continue
		}
		r := Result{Outcome: "ok"}
		if plain == largePlain && !zeros(p[smallPlain:]) {
			continue
		}
		if qr.large && plain != largePlain {
			r.Outcome = "small"
		}
		r.EDNS = int(binary.BigEndian.Uint16(p[16:18]))
		r.Case = p[18] == 1
		r.From = netip.AddrFrom16([16]byte(p[19:35])).Unmap()
		return r
	}
	return Result{Outcome: "unclear"}
}

// TXTData is the TXT record's strings as bytes, joined (dnstt splits its data into 255-byte strings): miekg/dns holds
// them escaped, packing them again undoes that.
func TXTData(txt *dns.TXT) ([]byte, error) {
	buf := make([]byte, 65535)
	off, err := dns.PackRR(txt, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	rdata := buf[off-int(txt.Hdr.Rdlength) : off]
	var out []byte
	for len(rdata) > 0 {
		n := int(rdata[0])
		if 1+n > len(rdata) {
			return nil, errors.New("a TXT string past its record")
		}
		out = append(out, rdata[1:1+n]...)
		rdata = rdata[1+n:]
	}
	return out, nil
}

func zeros(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
