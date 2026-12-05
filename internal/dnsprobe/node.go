package dnsprobe

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// Answer is the node's side of a probe (§4), for the tests' fake nodes: the answer to req if it is a probe of zone
// under key, as if the node saw it come from with EDNS size edns (0: none) and the label's case as it is; nil if
// req is not a probe. n is the answer's nonce.
func Answer(key []byte, zone string, req *dns.Msg, from netip.Addr, edns int, n [8]byte) *dns.Msg {
	if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeTXT {
		return nil
	}
	name := req.Question[0].Name
	suffix := "." + NormalZone(zone) + "."
	if !strings.HasSuffix(strings.ToLower(name), suffix) {
		return nil
	}
	label := name[:len(name)-len(suffix)]
	if len(label) != 39 || strings.Contains(label, ".") {
		return nil
	}
	q, err := b32.DecodeString(strings.ToUpper(label))
	if err != nil || len(q) != labelSize || q[0] != version {
		return nil
	}
	want, _ := Label(key, zone, binary.BigEndian.Uint32(q[2:6]), [8]byte(q[6:14]), q[1] == 1)
	if want != strings.ToLower(label) {
		return nil
	}
	seen := binary.BigEndian.AppendUint16(nil, uint16(edns))
	if label != strings.ToLower(label) {
		seen = append(seen, 1)
	} else {
		seen = append(seen, 0)
	}
	addr := from.As16()
	seen = append(seen, addr[:]...)
	p := append(Token(key, q, seen), seen...)
	if q[1] == 1 && edns >= 1206 {
		p = append(p, make([]byte, largePlain-smallPlain)...)
	}
	data := append(n[:], Crypt(key, q, n[:], p)...)
	var rdata []byte
	for len(data) > 0 {
		k := min(len(data), 255)
		rdata = append(append(rdata, byte(k)), data[:k]...)
		data = data[k:]
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.Answer = []dns.RR{&dns.RFC3597{
		Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Rdata: hex.EncodeToString(rdata),
	}}
	if req.IsEdns0() != nil {
		resp.SetEdns0(4096, false)
	}
	return resp
}
