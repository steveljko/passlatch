// Package icons fetches website icons for the front end, so that browsers
// never contact the sites in someone's vault. It is built to be safe to
// point at arbitrary host names:
//
//   - Only public unicast addresses are dialled (checked after DNS
//     resolution, on every connection including redirects), on port 443.
//   - Only HTTPS, at most three redirects, short timeouts, small bodies.
//   - Only raster images recognised by their magic bytes are returned
//     (PNG, ICO, GIF, JPEG, WebP); SVG and anything else is refused.
//   - Results, including misses, are cached in memory with a bounded size,
//     and concurrent requests for one host share a single fetch.
package icons

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"
)

// ErrNotFound means the site has no usable icon (or could not be reached).
var ErrNotFound = errors.New("icon not found")

// ErrInvalidHost means the name is not a public DNS host name.
var ErrInvalidHost = errors.New("invalid host")

// Icon is a fetched image.
type Icon struct {
	Data []byte
	Type string // image/png, image/x-icon, image/gif, image/jpeg, image/webp
}

const (
	maxPageBytes   = 512 << 10
	maxIconBytes   = 256 << 10
	maxCandidates  = 4
	maxRedirects   = 3
	hitTTL         = 24 * time.Hour
	missTTL        = time.Hour
	maxCacheItems  = 5000
	maxCacheBytes  = 64 << 20
	fetchTimeout   = 10 * time.Second
	requestTimeout = 5 * time.Second
	maxConcurrent  = 8
)

// Options adjust a Service; the zero value is right for production.
type Options struct {
	// DialContext replaces the public-address-only dialer (tests).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLS replaces the default TLS configuration (tests).
	TLS *tls.Config
	// Now replaces time.Now (tests).
	Now func() time.Time
}

// Service fetches and caches icons.
type Service struct {
	client *http.Client
	now    func() time.Time
	group  singleflight.Group
	sem    chan struct{}

	mu    sync.Mutex
	cache map[string]*entry
	order []string // insertion order, for eviction
	bytes int
}

type entry struct {
	icon    *Icon // nil for a cached miss
	expires time.Time
}

// New returns a Service.
func New(o Options) *Service {
	dial := o.DialContext
	if dial == nil {
		d := &net.Dialer{Timeout: requestTimeout, Control: publicOnly}
		dial = d.DialContext
	}
	tr := &http.Transport{
		Proxy:                 nil, // never via an environment proxy
		DialContext:           dial,
		TLSClientConfig:       o.TLS,
		TLSHandshakeTimeout:   requestTimeout,
		ResponseHeaderTimeout: requestTimeout,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		client: &http.Client{
			Transport: tr,
			Timeout:   requestTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxRedirects {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return errors.New("redirect away from https")
				}
				return nil
			},
		},
		now:   now,
		sem:   make(chan struct{}, maxConcurrent),
		cache: make(map[string]*entry),
	}
}

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHost lower-cases host and checks it is a public-looking DNS
// name: at least two labels, letters, digits and hyphens (IDNs arrive in
// punycode), not an IP address and not a local name.
func NormalizeHost(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(h) > 253 {
		return "", ErrInvalidHost
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", ErrInvalidHost
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", ErrInvalidHost
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", ErrInvalidHost
		}
	}
	switch labels[len(labels)-1] {
	case "localhost", "local", "internal", "lan", "home", "corp", "intranet", "test", "invalid", "example", "onion":
		return "", ErrInvalidHost
	}
	return h, nil
}

// Cached reports whether host's result is already known, so callers can
// rate-limit only the requests that reach the network.
func (s *Service) Cached(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[host]
	return ok && s.now().Before(e.expires)
}

// Get returns the icon for host (already normalised).
func (s *Service) Get(ctx context.Context, host string) (*Icon, error) {
	if e, ok := s.lookup(host); ok {
		if e.icon == nil {
			return nil, ErrNotFound
		}
		return e.icon, nil
	}
	v, err, _ := s.group.Do(host, func() (any, error) {
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// Detached from the caller so one cancelled request does not
		// spoil the shared result.
		fctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		icon := s.fetch(fctx, host)
		s.store(host, icon)
		return icon, nil
	})
	if err != nil {
		return nil, err
	}
	icon, _ := v.(*Icon)
	if icon == nil {
		return nil, ErrNotFound
	}
	return icon, nil
}

func (s *Service) lookup(host string) (*entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[host]
	if !ok || !s.now().Before(e.expires) {
		return nil, false
	}
	return e, true
}

func (s *Service) store(host string, icon *Icon) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ttl := missTTL
	size := len(host) + 64
	if icon != nil {
		ttl = hitTTL
		size += len(icon.Data)
	}
	if old, ok := s.cache[host]; ok {
		s.bytes -= entrySize(host, old)
	} else {
		s.order = append(s.order, host)
	}
	s.cache[host] = &entry{icon: icon, expires: s.now().Add(ttl)}
	s.bytes += size
	for (len(s.cache) > maxCacheItems || s.bytes > maxCacheBytes) && len(s.order) > 0 {
		oldest := s.order[0]
		s.order = s.order[1:]
		if e, ok := s.cache[oldest]; ok {
			s.bytes -= entrySize(oldest, e)
			delete(s.cache, oldest)
		}
	}
}

func entrySize(host string, e *entry) int {
	n := len(host) + 64
	if e.icon != nil {
		n += len(e.icon.Data)
	}
	return n
}

// fetch tries the page's declared icons, best first, then /favicon.ico.
func (s *Service) fetch(ctx context.Context, host string) *Icon {
	base := &url.URL{Scheme: "https", Host: host, Path: "/"}
	var candidates []*url.URL
	page, final, err := s.get(ctx, base.String(), maxPageBytes, "text/html,application/xhtml+xml")
	if err == nil {
		candidates = linkIcons(page, final)
	}
	candidates = append(candidates, &url.URL{Scheme: "https", Host: host, Path: "/favicon.ico"})
	tried := 0
	seen := map[string]bool{}
	for _, c := range candidates {
		if tried >= maxCandidates || ctx.Err() != nil {
			break
		}
		key := c.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if c.Scheme == "data" {
			if icon := decodeDataURL(c); icon != nil {
				return icon
			}
			continue
		}
		if c.Scheme != "https" {
			continue
		}
		tried++
		body, _, err := s.get(ctx, key, maxIconBytes, "image/*")
		if err != nil {
			continue
		}
		if icon := sniff(body); icon != nil {
			return icon
		}
	}
	return nil
}

func (s *Service) get(ctx context.Context, rawURL string, limit int64, accept string) ([]byte, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "passlatch-icons/1")
	res, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(body)) > limit {
		return nil, nil, errors.New("too large")
	}
	return body, res.Request.URL, nil
}

var (
	linkRE = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	attrRE = regexp.MustCompile(`(?is)\b(rel|href|sizes|type)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	headRE = regexp.MustCompile(`(?is)</head\s*>`)
)

type candidate struct {
	u     *url.URL
	score int
}

// linkIcons extracts icon links from the page's <head>, best first:
// larger declared sizes, then apple-touch-icon, then PNG over ICO. SVG
// icons are skipped (they are not served).
func linkIcons(page []byte, base *url.URL) []*url.URL {
	if loc := headRE.FindIndex(page); loc != nil {
		page = page[:loc[0]]
	}
	var cs []candidate
	for _, tag := range linkRE.FindAll(page, 64) {
		attrs := map[string]string{}
		for _, m := range attrRE.FindAllSubmatch(tag, -1) {
			v := string(m[3]) + string(m[4]) + string(m[5])
			attrs[strings.ToLower(string(m[1]))] = htmlUnescape(strings.TrimSpace(v))
		}
		rel := " " + strings.ToLower(attrs["rel"]) + " "
		touch := strings.Contains(rel, "apple-touch-icon")
		if !touch && !strings.Contains(rel, " icon ") {
			continue
		}
		href := attrs["href"]
		typ := strings.ToLower(attrs["type"])
		if href == "" || strings.Contains(typ, "svg") || strings.HasSuffix(strings.ToLower(strings.SplitN(href, "?", 2)[0]), ".svg") {
			continue
		}
		u, err := base.Parse(href)
		if err != nil {
			continue
		}
		size := largestSize(attrs["sizes"])
		score := min(size, 256)
		if size == 0 {
			score = 32
			if touch {
				score = 180
			}
		}
		if strings.Contains(typ, "png") || strings.HasSuffix(strings.ToLower(u.Path), ".png") {
			score += 5
		}
		cs = append(cs, candidate{u: u, score: score})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].score > cs[j].score })
	out := make([]*url.URL, len(cs))
	for i, c := range cs {
		out[i] = c.u
	}
	return out
}

func largestSize(sizes string) int {
	best := 0
	for _, s := range strings.Fields(strings.ToLower(sizes)) {
		w, _, ok := strings.Cut(s, "x")
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(w); err == nil && n > best {
			best = n
		}
	}
	return best
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&#38;", "&", "&quot;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">").Replace(s)
}

func decodeDataURL(u *url.URL) *Icon {
	meta, data, ok := strings.Cut(u.Opaque, ",")
	if !ok || !strings.HasSuffix(meta, ";base64") || len(data) > maxIconBytes*4/3+4 {
		return nil
	}
	b, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil
	}
	return sniff(b)
}

// sniff recognises the raster formats browsers render as <img>.
func sniff(b []byte) *Icon {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return &Icon{Data: b, Type: "image/png"}
	case bytes.HasPrefix(b, []byte{0, 0, 1, 0}) && len(b) > 6:
		return &Icon{Data: b, Type: "image/x-icon"}
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return &Icon{Data: b, Type: "image/gif"}
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return &Icon{Data: b, Type: "image/jpeg"}
	case len(b) > 12 && bytes.HasPrefix(b, []byte("RIFF")) && string(b[8:12]) == "WEBP":
		return &Icon{Data: b, Type: "image/webp"}
	}
	return nil
}

// publicOnly is a net.Dialer Control hook: it runs after DNS resolution
// for every connection, so names that resolve to private addresses and
// redirects to them are both refused.
func publicOnly(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" {
		return errors.New("icons: refusing non-TCP connection")
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if ap.Port() != 443 {
		return errors.New("icons: refusing non-443 port")
	}
	if !IsPublic(ap.Addr()) {
		return errors.New("icons: refusing non-public address")
	}
	return nil
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 can reach private IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"), // IETF protocol assignments (incl. Teredo)
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4 can embed private IPv4
}

// IsPublic reports whether addr is a globally routable unicast address.
func IsPublic(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}
