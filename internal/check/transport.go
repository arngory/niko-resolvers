package check

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// Endpoint is one way to reach a resolver, ready to dial.
type Endpoint struct {
	Transport string // udp, tcp, dot, doh
	// Label is how the endpoint is written in the results: as in the list, or "private" for an explicit private
	// address
	Label string
	// Addr is host:port to dial (the host may be a name for dot and doh without an ip)
	Addr string
	// ServerName is the name the certificate is checked against (dot); "" for an address
	ServerName string
	URL        string // doh
	// IP is the endpoint's address when it has one: what an exit is compared with, never written for private ones
	IP netip.Addr
}

// exchanger sends one query and reads its answer over one endpoint; it keeps a connection between queries where
// the transport has one.
type exchanger interface {
	exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error)
	close()
}

func newExchanger(e Endpoint, roots *x509.CertPool) exchanger {
	switch e.Transport {
	case "udp":
		return &udpEx{addr: e.Addr}
	case "tcp":
		return &streamEx{addr: e.Addr}
	case "dot":
		return &streamEx{addr: e.Addr, tls: &tls.Config{ServerName: e.ServerName, RootCAs: roots, MinVersion: tls.VersionTLS12}}
	default:
		return newDoH(e, roots)
	}
}

type udpEx struct{ addr string }

func (u *udpEx) close() {}

func (u *udpEx) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	packed, err := m.Pack()
	if err != nil {
		return nil, "", err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", u.addr)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if _, err := conn.Write(packed); err != nil {
		return nil, "", err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, "", err
		}
		resp := new(dns.Msg)
		// another ID is a stray answer: wait for ours
		if resp.Unpack(buf[:n]) == nil && resp.Id == m.Id {
			return resp, "", nil
		}
	}
}

// streamEx is DNS over TCP, or over TLS (DoT): RFC 7766 framing on one connection, kept for the endpoint's next
// queries, dropped on any error.
type streamEx struct {
	addr string
	tls  *tls.Config
	conn net.Conn
}

func (s *streamEx) close() {
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
}

func (s *streamEx) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	resp, err := s.try(ctx, m)
	if err != nil {
		s.close()
	}
	return resp, "", err
}

func (s *streamEx) try(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	packed, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if s.conn == nil {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", s.addr)
		if err != nil {
			return nil, err
		}
		if s.tls != nil {
			tc := tls.Client(conn, s.tls)
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, &tlsError{err}
			}
			conn = tc
		}
		s.conn = conn
	}
	if dl, ok := ctx.Deadline(); ok {
		s.conn.SetDeadline(dl)
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(packed)))
	if _, err := s.conn.Write(append(frame, packed...)); err != nil {
		return nil, err
	}
	for {
		var size [2]byte
		if _, err := io.ReadFull(s.conn, size[:]); err != nil {
			return nil, err
		}
		body := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(s.conn, body); err != nil {
			return nil, err
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(body); err != nil {
			return nil, errMalformed
		}
		if resp.Id == m.Id {
			return resp, nil
		}
	}
}

type dohEx struct {
	url    string
	client *http.Client
}

func newDoH(e Endpoint, roots *x509.CertPool) *dohEx {
	var d net.Dialer
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		// the endpoint's ip, when the list gives one, instead of resolving the URL's host; the host stays the SNI
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if e.Addr != "" {
				addr = e.Addr
			}
			return d.DialContext(ctx, network, addr)
		},
		IdleConnTimeout: 90 * time.Second,
	}
	return &dohEx{url: e.URL, client: &http.Client{
		Transport: tr,
		// a resolver that redirects is not one to tunnel through
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (h *dohEx) close() { h.client.CloseIdleConnections() }

func (h *dohEx) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, string, error) {
	// RFC 8484 §4.1: ID 0 on DoH
	id := m.Id
	m.Id = 0
	packed, err := m.Pack()
	m.Id = id
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(packed))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := h.client.Do(req)
	if err != nil {
		var cerr *tls.CertificateVerificationError
		var rerr tls.RecordHeaderError
		if errors.As(err, &cerr) || errors.As(err, &rerr) || strings.Contains(err.Error(), "tls: ") {
			return nil, "", &tlsError{err}
		}
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.Proto, errHTTP
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, resp.Proto, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, resp.Proto, errMalformed
	}
	if out.Id != 0 {
		return nil, resp.Proto, errMismatch
	}
	out.Id = id
	return out, resp.Proto, nil
}

var (
	errMalformed = errors.New("malformed")
	errMismatch  = errors.New("mismatch")
	errHTTP      = errors.New("http")
	errResolve   = errors.New("resolve")
)

type tlsError struct{ err error }

func (e *tlsError) Error() string { return "tls: " + e.err.Error() }
func (e *tlsError) Unwrap() error { return e.err }

// statusOf turns an error into one of record.Statuses. An error's text never goes out: it may hold the local
// address and port.
func statusOf(err error) string {
	var ne net.Error
	var dnsErr *net.DNSError
	var tlsErr *tlsError
	var cerr *tls.CertificateVerificationError
	var uerr x509.UnknownAuthorityError
	var herr x509.HostnameError
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, errMalformed):
		return "malformed"
	case errors.Is(err, errMismatch):
		return "mismatch"
	case errors.Is(err, errHTTP):
		return "http"
	case errors.Is(err, errResolve), errors.As(err, &dnsErr):
		return "resolve"
	case errors.As(err, &tlsErr), errors.As(err, &cerr), errors.As(err, &uerr), errors.As(err, &herr):
		return "tls"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.EPIPE):
		return "reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	}
	var uerr2 *url.Error
	if errors.As(err, &uerr2) && uerr2.Timeout() {
		return "timeout"
	}
	return "error"
}

// sameQuestion checks that resp answers m.
func sameQuestion(m, resp *dns.Msg) error {
	if len(resp.Question) != 1 || !strings.EqualFold(resp.Question[0].Name, m.Question[0].Name) ||
		resp.Question[0].Qtype != m.Question[0].Qtype || resp.Question[0].Qclass != m.Question[0].Qclass {
		return fmt.Errorf("%w: another question", errMismatch)
	}
	return nil
}
