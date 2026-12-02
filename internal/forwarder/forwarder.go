// Package forwarder relays an allowed, credential-injected request to its
// upstream and streams the response back. It makes no decisions: by the time
// Forward is called the request has a verified identity, an allow verdict,
// and resolved credentials.
//
// The upstream destination is reconstructed from the vendor-attested SNI
// (RequestRecord.Host), never from the inbound request's Host header.
package forwarder

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/exgress/exgress/internal/core"
)

// Options tune the shared transport and the per-request timeout.
type Options struct {
	// UpstreamTimeout bounds the whole upstream round trip, response body
	// included. Zero means no timeout, which is not recommended in
	// production: a hung upstream would hold a gateway connection open.
	UpstreamTimeout time.Duration
	// TLSHandshakeTimeout, IdleConnTimeout and MaxIdleConnsPerHost shape
	// the keep-alive pool. Zero values take Go's defaults.
	TLSHandshakeTimeout time.Duration
	IdleConnTimeout     time.Duration
	MaxIdleConnsPerHost int
	// DialContext overrides how upstream connections are opened. Tests use
	// it to redirect every upstream to a local server while the request
	// still carries the real SNI in its Host slot.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLSClientConfig customises the upstream TLS client — typically to add
	// a private CA for upstreams inside a customer network. nil means the
	// system roots; verification is never disabled.
	TLSClientConfig *tls.Config
}

// DefaultUpstreamTimeout is the round-trip budget when Options leaves it
// unset. It is generous enough for a slow API call and short enough that a
// black-holed upstream does not pin connections.
const DefaultUpstreamTimeout = 30 * time.Second

// Forwarder holds the keep-alive connection pool shared by every request.
type Forwarder struct {
	client *http.Client
}

// New builds a forwarder with one pooled transport.
func New(opts Options) *Forwarder {
	timeout := opts.UpstreamTimeout
	if timeout == 0 {
		timeout = DefaultUpstreamTimeout
	}
	dial := opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   positiveIntOr(opts.MaxIdleConnsPerHost, 32),
		IdleConnTimeout:       positiveDurationOr(opts.IdleConnTimeout, 90*time.Second),
		TLSHandshakeTimeout:   positiveDurationOr(opts.TLSHandshakeTimeout, 10*time.Second),
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       opts.TLSClientConfig,
		// Do not let the HTTP/2 connection remember header values. With the
		// default HPACK dynamic table the encoder keeps an injected
		// credential indexed on the connection and later requests reference
		// it by index instead of re-sending it — measured: a steady-state
		// request is ~85 bytes smaller with the table than without, exactly
		// the size of the Authorization header. That copy lives in the
		// connection for as long as it is pooled and is not reachable by the
		// zeroing below. A table size of 1 byte holds no entries, so every
		// request carries its own full header and nothing is retained.
		HTTP2: &http.HTTP2Config{MaxEncoderHeaderTableSize: 1},
	}
	return &Forwarder{client: &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// Never follow redirects. A 3xx from the upstream is relayed to the
		// sandbox as-is. Following one would let any upstream (or an open
		// redirect on a mapped host) send the gateway's injected credential
		// and the request body to an arbitrary, unmapped destination.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func positiveDurationOr(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

func positiveIntOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// hopByHop headers are per-connection and must never be forwarded in either
// direction (RFC 9110 §7.6.1).
var hopByHop = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true,
	"transfer-encoding": true, "te": true, "trailer": true, "upgrade": true,
	"proxy-authenticate": true, "proxy-authorization": true,
}

// vendorHeaderPrefix marks the firewall's own forwarding headers. They
// describe the sandbox-to-gateway hop and have no meaning upstream.
const vendorHeaderPrefix = "vercel-"

// ErrUnavailable marks every failure to reach or complete a round trip with
// the upstream. The caller renders it as 502 upstream_unavailable.
var ErrUnavailable = errors.New("upstream unavailable")

// Result reports what the upstream did.
type Result struct {
	// StatusCode is the upstream's HTTP status. Zero when Forward returns
	// an error before any response arrived.
	StatusCode int
}

// Forward sends the request upstream and writes the upstream's response to
// w.
//
// injected holds the resolved values for the mapping's inject_headers, keyed
// by header name. Each listed header replaces the sandbox's own value for
// that name outright, so the sandbox's credential never reaches the
// upstream.
//
// Values are byte slices because header values are secrets. Forward zeroes
// the caller's slices on every exit path once the request has been written.
// That is the whole of what the gateway can guarantee, and it is less than
// "the secret is gone": net/http headers are strings, whose backing memory
// Go never zeroes, so one immutable copy of each value exists from here
// until the request object is collected. The transport is configured so
// that nothing retains the value beyond that — the HTTP/2 connection does
// not index it into its HPACK table (see New). Residual copies the gateway
// cannot reach: the Go runtime's own buffers until GC, and any upstream
// connection buffer the kernel or a TLS layer still holds. The guarantee is
// "not retained, not logged, not receipted, not sent anywhere but the
// mapped upstream" — not "erased from memory".
//
// On success the response has been fully written to w and the returned
// Result carries the upstream status. On error nothing further is written to
// w — the caller owns rendering the failure when no status has been sent —
// and the error wraps ErrUnavailable. Forward never logs header values.
func (f *Forwarder) Forward(ctx context.Context, w http.ResponseWriter, rec *core.RequestRecord, body []byte, injected map[string][]byte) (Result, error) {
	// Zero the caller's slices on every exit path.
	defer func() {
		for _, v := range injected {
			zero(v)
		}
	}()

	upURL, err := upstreamURL(rec)
	if err != nil {
		return Result{}, err
	}

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	} else {
		bodyReader = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, rec.Method, upURL.String(), bodyReader)
	if err != nil {
		return Result{}, fmt.Errorf("%w: build request: %v", ErrUnavailable, err)
	}
	// The upstream Host is the SNI. req.Host is what Go writes in the
	// request's Host slot; it is never taken from the inbound request.
	req.Host = upstreamHostHeader(rec)

	for k, v := range rec.Headers {
		lk := strings.ToLower(k)
		if isVendorHeader(lk) || hopByHop[lk] || lk == "host" || lk == "content-length" || isClientForwardingHeader(lk) {
			continue
		}
		// A header the mapping injects is replaced, not merged.
		if _, replaced := injected[http.CanonicalHeaderKey(k)]; replaced {
			continue
		}
		req.Header.Add(k, v)
	}
	for k, v := range injected {
		req.Header.Set(k, string(v))
	}
	req.ContentLength = int64(len(body))

	resp, err := f.client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrUnavailable, describeTransportError(err))
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	// Stream: a large upstream body is relayed in chunks, never buffered
	// whole in gateway memory.
	if _, err := io.Copy(w, resp.Body); err != nil {
		// Headers and part of the body are already on the wire, so the
		// sandbox sees a truncated response. The upstream status is still
		// reported for the receipt; the error tells the operator the relay
		// broke mid-stream.
		return Result{StatusCode: resp.StatusCode}, fmt.Errorf("%w: relay interrupted: %v", ErrUnavailable, err)
	}
	return Result{StatusCode: resp.StatusCode}, nil
}

// upstreamURL rebuilds the destination from the vendor-attested fields.
func upstreamURL(rec *core.RequestRecord) (*url.URL, error) {
	scheme := rec.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported upstream scheme %q", ErrUnavailable, scheme)
	}
	if rec.Host == "" {
		return nil, fmt.Errorf("%w: upstream host (forwarded SNI) is empty", ErrUnavailable)
	}
	// Parse the raw path so Go fills in Path (decoded) and RawPath (as
	// sent) consistently; an already-encoded path then passes upstream
	// byte-for-byte instead of being re-encoded.
	target, err := url.ParseRequestURI(rec.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid forwarded path: %v", ErrUnavailable, err)
	}
	return &url.URL{
		Scheme:   scheme,
		Host:     upstreamAuthority(scheme, rec.Host, rec.Port),
		Path:     target.Path,
		RawPath:  target.RawPath,
		RawQuery: rec.Query,
	}, nil
}

// upstreamAuthority is the SNI plus an explicit port when one was forwarded
// and it is not the scheme's default.
func upstreamAuthority(scheme, host, port string) string {
	if port == "" || isDefaultPort(scheme, port) {
		return host
	}
	return net.JoinHostPort(host, port)
}

// upstreamHostHeader is what goes in the request's Host slot: the SNI, with
// a non-default port appended. It is derived from the same fields as the
// URL authority so the two can never disagree.
func upstreamHostHeader(rec *core.RequestRecord) string {
	scheme := rec.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return upstreamAuthority(scheme, rec.Host, rec.Port)
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
}

// clientForwardingHeaders let a client assert its own network identity to
// the upstream. Sent verbatim they would let sandbox code spoof the source
// address an internal upstream's edge trusts (X-Forwarded-For is the classic
// IP-allowlist bypass). They are stripped; the upstream sees the gateway as
// its client, which is the truth.
var clientForwardingHeaders = map[string]bool{
	"x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-proto": true,
	"x-real-ip": true, "forwarded": true, "x-original-url": true, "x-rewrite-url": true,
	"x-forwarded-server": true, "x-forwarded-port": true,
}

func isClientForwardingHeader(lowerName string) bool {
	return clientForwardingHeaders[lowerName]
}

func isVendorHeader(lowerName string) bool {
	return strings.HasPrefix(lowerName, vendorHeaderPrefix)
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if hopByHop[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// describeTransportError keeps the error's class and the upstream host but
// drops the URL, which can carry a query the sandbox sent and would
// otherwise end up in a receipt reason.
func describeTransportError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	host := "upstream"
	if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
		host = u.Host
	}
	return fmt.Errorf("%s %s: %w", strings.ToUpper(ue.Op), host, ue.Err)
}
