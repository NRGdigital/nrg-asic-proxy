package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// UpstreamEndpoint is the parsed representation of a Stratum V1 or V2 upstream URL.
type UpstreamEndpoint struct {
	Host         string
	Port         int
	TLS          bool
	Protocol     string // "sv1" | "sv2"
	AuthorityKey string // Base58Check authority key for stratum2+tcp URLs
	Normalized   string
}

// ParseUpstreamURL parses stratum+tcp://, stratum+ssl://, stratum+tls://, tcp://, tls://,
// and stratum2+tcp://<host>:<port>/<authority_pubkey>.
// Port is required. Full Base58Check verification of AuthorityKey is performed by internal/sv2.
func ParseUpstreamURL(raw string) (UpstreamEndpoint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return UpstreamEndpoint{}, errors.New("empty upstream URL")
	}
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return UpstreamEndpoint{}, fmt.Errorf("missing scheme in upstream URL %q", raw)
	}
	scheme := strings.ToLower(s[:idx])
	rest := s[idx+3:]

	var ep UpstreamEndpoint
	switch scheme {
	case "stratum+tcp", "tcp", "stratum":
		ep.Protocol = "sv1"
		ep.TLS = false
		scheme = "stratum+tcp"
	case "stratum+ssl", "stratum+tls", "ssl", "tls":
		ep.Protocol = "sv1"
		ep.TLS = true
		scheme = "stratum+ssl"
	case "stratum2+tcp":
		ep.Protocol = "sv2"
		ep.TLS = false
		scheme = "stratum2+tcp"
	default:
		return UpstreamEndpoint{}, fmt.Errorf("unsupported upstream scheme %q", scheme)
	}

	var pathPart string
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		pathPart = strings.Trim(rest[slash+1:], "/")
		rest = rest[:slash]
	}

	h, pStr, err := net.SplitHostPort(rest)
	if err != nil {
		return UpstreamEndpoint{}, fmt.Errorf("upstream URL requires host:port: %w", err)
	}
	if h == "" {
		return UpstreamEndpoint{}, errors.New("missing upstream host")
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return UpstreamEndpoint{}, fmt.Errorf("invalid upstream port %q", pStr)
	}
	ep.Host = h
	ep.Port = p

	if ep.Protocol == "sv2" {
		if pathPart == "" {
			return UpstreamEndpoint{}, errors.New("stratum2+tcp URL requires /<AUTHORITY_PUBKEY>")
		}
		if strings.Contains(pathPart, "/") {
			return UpstreamEndpoint{}, errors.New("stratum2+tcp authority key must be a single path segment")
		}
		if err := validateAuthorityKeySyntax(pathPart); err != nil {
			return UpstreamEndpoint{}, err
		}
		ep.AuthorityKey = pathPart
		ep.Normalized = fmt.Sprintf("%s://%s/%s", scheme, net.JoinHostPort(h, strconv.Itoa(p)), pathPart)
	} else {
		if pathPart != "" {
			return UpstreamEndpoint{}, fmt.Errorf("unexpected path %q in %s URL", pathPart, scheme)
		}
		ep.Normalized = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h, strconv.Itoa(p)))
	}
	return ep, nil
}

func validateAuthorityKeySyntax(key string) error {
	if len(key) < 40 || len(key) > 120 {
		return fmt.Errorf("sv2 authority key length %d out of range [40,120]", len(key))
	}
	for i := 0; i < len(key); i++ {
		if !strings.ContainsRune(base58Alphabet, rune(key[i])) {
			return fmt.Errorf("sv2 authority key contains non-Base58 character %q", key[i])
		}
	}
	return nil
}

// PoolSlug maps a pool hostname and protocol into a canonical telemetry slug.
func PoolSlug(host, protocol string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	var slug string
	switch {
	case h == "btc.nrg.monster":
		slug = "nrg-monster-btc"
	case h == "datum.nrg.monster":
		slug = "nrg-monster-datum"
	case h == "solo.nrg.monster":
		slug = "nrg-monster-solo"
	case h == "zec.nrg.monster":
		slug = "nrg-monster-zec"
	case strings.HasSuffix(h, ".nrg.monster") || h == "nrg.monster":
		slug = "nrg-monster"
	case strings.Contains(h, "dmnd.work") || strings.Contains(h, "demand"):
		slug = "demand"
	case strings.Contains(h, "foundry"):
		slug = "foundry"
	case strings.Contains(h, "antpool"):
		slug = "antpool"
	case strings.Contains(h, "f2pool"):
		slug = "f2pool"
	case strings.Contains(h, "braiins") || strings.Contains(h, "slushpool"):
		slug = "braiins"
	case strings.Contains(h, "viabtc"):
		slug = "viabtc"
	case strings.Contains(h, "luxor"):
		slug = "luxor"
	case strings.Contains(h, "ocean.xyz"):
		slug = "ocean"
	case strings.Contains(h, "2miners"):
		slug = "2miners"
	case strings.Contains(h, "flypool"):
		slug = "flypool"
	case strings.Contains(h, "herominers"):
		slug = "herominers"
	default:
		slug = sanitizeSlug(h)
	}
	if strings.EqualFold(protocol, "sv2") && !strings.HasSuffix(slug, "-sv2") {
		slug += "-sv2"
	}
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	if slug == "" {
		return "custom"
	}
	return slug
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 48 {
		out = strings.Trim(out[:48], "-")
	}
	return out
}

// ResolveUpstreamMode resolves "auto" to "aggregate" for exact nrg.monster hosts
// (nrg.monster or *.nrg.monster) and "passthrough" elsewhere.
func ResolveUpstreamMode(host, mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m != "" && m != "auto" {
		return m
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "nrg.monster" || strings.HasSuffix(h, ".nrg.monster") {
		return "aggregate"
	}
	return "passthrough"
}

// PoolDisplayLabel turns a hostname into a concise UI label.
func PoolDisplayLabel(host string) string {
	slug := PoolSlug(host, "sv1")
	switch slug {
	case "nrg-monster-btc":
		return "NRG Monster GridPool"
	case "nrg-monster-datum":
		return "NRG Monster DATUM"
	case "nrg-monster-solo":
		return "NRG Monster Solo"
	case "nrg-monster-zec":
		return "NRG Monster ZEC"
	case "nrg-monster":
		return "NRG Monster"
	case "demand":
		return "DEMAND"
	case "foundry":
		return "Foundry"
	case "antpool":
		return "Antpool"
	case "f2pool":
		return "F2Pool"
	case "braiins":
		return "Braiins Pool"
	case "viabtc":
		return "ViaBTC"
	case "luxor":
		return "Luxor"
	case "ocean":
		return "OCEAN"
	case "2miners":
		return "2Miners"
	case "flypool":
		return "Flypool"
	case "herominers":
		return "HeroMiners"
	}
	if h := strings.TrimSpace(host); h != "" {
		return h
	}
	return "Pool"
}
