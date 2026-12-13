// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package scanner

import (
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"Zack-Vulscan-v2/util"

	"golang.org/x/text/encoding/simplifiedchinese"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var (
	titleRe        = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	tagRe          = regexp.MustCompile(`(?s)<[^>]*>`)
	linkTagRe      = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	linkAttrRe     = regexp.MustCompile(`(?is)([a-zA-Z0-9_-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	metaCharsetRe  = regexp.MustCompile(`(?is)<meta[^>]+charset\s*=\s*["']?\s*([a-zA-Z0-9_-]+)`)
	ctypeCharsetRe = regexp.MustCompile(`(?i)charset\s*=\s*["']?\s*([a-zA-Z0-9_-]+)`)
)

type AssetResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
	Title      string
	Server     string
	CertInfo   string
	IconHash   string
	IconHashes []string
}

type ProbeResult struct {
	URL      string
	Response *AssetResponse
}

func ScanAsset(rawURL, proxy string, timeoutSec int) ([]ProbeResult, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	scheme := u.Scheme
	if scheme == "" {
		u.Scheme = "http"
		scheme = "http"
	}

	if u.Port() == "" {
		if scheme == "https" {
			u.Host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			u.Host = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	origScheme := u.Scheme
	origHost := u.Host
	var results []ProbeResult

	// Try the given scheme
	resp, err := doRequest(u.String(), proxy, timeoutSec)
	if err == nil {
		hashes := computeIconHashes(u.String(), resp.Body, proxy, timeoutSec)
		if len(hashes) > 0 {
			resp.IconHashes = hashes
			resp.IconHash = hashes[0]
		}
		results = append(results, ProbeResult{URL: u.String(), Response: resp})
	}

	// Always try the other scheme
	switch origScheme {
	case "http":
		u.Scheme = "https"
		origPort := u.Port()
		if origPort == "" || origPort == "80" {
			u.Host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			u.Host = origHost
		}
		resp2, err2 := doRequest(u.String(), proxy, timeoutSec)
		if err2 != nil && origPort != "" && origPort != "80" && origPort != "443" {
			u.Host = net.JoinHostPort(u.Hostname(), "443")
			resp2, err2 = doRequest(u.String(), proxy, timeoutSec)
		}
		if err2 == nil {
			hashes := computeIconHashes(u.String(), resp2.Body, proxy, timeoutSec)
			if len(hashes) > 0 {
				resp2.IconHashes = hashes
				resp2.IconHash = hashes[0]
			}
			results = append(results, ProbeResult{URL: u.String(), Response: resp2})
		}
	case "https":
		u.Scheme = "http"
		origPort := u.Port()
		if origPort == "" || origPort == "443" {
			u.Host = net.JoinHostPort(u.Hostname(), "80")
		} else {
			u.Host = origHost
		}
		resp2, err2 := doRequest(u.String(), proxy, timeoutSec)
		if err2 != nil && origPort != "" && origPort != "443" && origPort != "80" {
			u.Host = net.JoinHostPort(u.Hostname(), "80")
			resp2, err2 = doRequest(u.String(), proxy, timeoutSec)
		}
		if err2 == nil {
			hashes := computeIconHashes(u.String(), resp2.Body, proxy, timeoutSec)
			if len(hashes) > 0 {
				resp2.IconHashes = hashes
				resp2.IconHash = hashes[0]
			}
			results = append(results, ProbeResult{URL: u.String(), Response: resp2})
		}
	}

	if len(results) == 0 {
		return nil, err
	}
	return results, nil
}

func doRequest(rawURL, proxy string, timeoutSec int) (*AssetResponse, error) {
	client := util.GetHTTPClient(timeoutSec, proxy)
	resp, err := doGET(client, rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Limit the response body to 2 MB to avoid excessive memory use.
	const maxBodySize = 2 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %v", err)
	}
	body = decodeCharset(body, resp.Header.Get("Content-Type"))

	title := extractTitle(body)
	server := resp.Header.Get("Server")

	headers := make(map[string]string)
	for k, v := range resp.Header {
		if len(v) > 0 {
			// Keep every value so fingerprints can match e.g. a second
			// Set-Cookie header, not just the first one.
			headers[strings.ToLower(k)] = strings.Join(v, ", ")
		}
	}

	certInfo := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		certInfo = cert.Subject.String() + " | " + cert.Issuer.String()
	}

	return &AssetResponse{
		StatusCode: resp.StatusCode,
		Headers:    headers,
		Body:       body,
		Title:      title,
		Server:     server,
		CertInfo:   certInfo,
	}, nil
}

func doGET(client *http.Client, rawURL string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", browserUserAgent)
	return client.Do(req)
}

func computeIconHashes(baseURL string, pageBody []byte, proxy string, timeoutSec int) []string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	client := util.GetHTTPClient(timeoutSec, proxy)

	fallback := *u
	fallback.Path = "/favicon.ico"
	fallback.RawQuery = ""
	fallback.Fragment = ""

	var candidates []string
	if iconURL := findIconURL(u, pageBody); iconURL != "" {
		candidates = append(candidates, iconURL)
	}
	if fallback.String() != "" && (len(candidates) == 0 || candidates[0] != fallback.String()) {
		candidates = append(candidates, fallback.String())
	}

	for _, iconURL := range candidates {
		if body, err := fetchIcon(client, iconURL); err == nil && len(body) > 0 {
			return faviconHashes(body)
		}
		if pu, err := url.Parse(iconURL); err == nil && pu.Scheme == "http" {
			pu.Scheme = "https"
			if body, err := fetchIcon(client, pu.String()); err == nil && len(body) > 0 {
				return faviconHashes(body)
			}
		}
	}
	return nil
}

func fetchIcon(client *http.Client, iconURL string) ([]byte, error) {
	resp, err := doGET(client, iconURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("favicon status code: %d", resp.StatusCode)
	}
	const maxIconSize = 256 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIconSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > maxIconSize {
		return nil, fmt.Errorf("invalid favicon size: %d", len(body))
	}
	return body, nil
}

// findIconURL returns the first same-host icon declared by the page.
// Cross-host icons are skipped to avoid turning a scan into an SSRF vector.
func findIconURL(base *url.URL, body []byte) string {
	for _, tag := range linkTagRe.FindAll(body, 20) {
		attrs := parseLinkAttrs(string(tag))
		rel := strings.ToLower(attrs["rel"])
		if rel == "" || !strings.Contains(rel, "icon") {
			continue
		}
		href := strings.TrimSpace(attrs["href"])
		if href == "" {
			continue
		}
		ref, err := url.Parse(href)
		if err != nil {
			continue
		}
		icon := base.ResolveReference(ref)
		if icon.Scheme != "http" && icon.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(icon.Hostname(), base.Hostname()) {
			continue
		}
		return icon.String()
	}
	return ""
}

func parseLinkAttrs(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range linkAttrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		value := m[3]
		if value == "" {
			value = m[4]
		}
		if value == "" {
			value = m[5]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

// faviconHashes returns both common favicon hash encodings: plain base64 and
// the 76-column base64 variant used by the FOFA algorithm.
func faviconHashes(body []byte) []string {
	b64 := base64.StdEncoding.EncodeToString(body)
	if b64 == "" {
		return nil
	}
	out := []string{fmt.Sprintf("%d", uint32(mmh3Hash(b64)))}

	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 76 {
		if wrapped.Len() > 0 {
			wrapped.WriteByte('\n')
		}
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString(b64[i:end])
	}
	wrapped.WriteByte('\n')
	wrappedHash := fmt.Sprintf("%d", uint32(mmh3Hash(wrapped.String())))
	if wrappedHash != out[0] {
		out = append(out, wrappedHash)
	}
	return out
}

func mmh3Hash(s string) int32 {
	length := len(s)
	nblocks := length / 4
	var h uint32

	for i := 0; i < nblocks; i++ {
		k := uint32(s[i*4]) | uint32(s[i*4+1])<<8 | uint32(s[i*4+2])<<16 | uint32(s[i*4+3])<<24
		k *= 0xcc9e2d51
		k = (k << 15) | (k >> 17)
		k *= 0x1b873593
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}

	tail := s[nblocks*4:]
	var k1 uint32
	switch len(tail) & 3 {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= 0xcc9e2d51
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= 0x1b873593
		h ^= k1
	}

	h ^= uint32(length)
	h ^= (h >> 16)
	h *= 0x85ebca6b
	h ^= (h >> 13)
	h *= 0xc2b2ae35
	h ^= (h >> 16)

	return int32(h)
}

// decodeCharset converts legacy Chinese encodings to UTF-8 before fingerprint
// matching. Valid UTF-8 is left untouched even if a server mislabels it.
func decodeCharset(body []byte, contentType string) []byte {
	if len(body) == 0 || utf8.Valid(body) {
		return body
	}

	charset := ""
	if contentType != "" {
		if _, params, err := mime.ParseMediaType(contentType); err == nil {
			charset = params["charset"]
		}
		if charset == "" {
			if m := ctypeCharsetRe.FindStringSubmatch(contentType); len(m) > 1 {
				charset = m[1]
			}
		}
	}
	if charset == "" {
		head := body
		if len(head) > 4096 {
			head = head[:4096]
		}
		if m := metaCharsetRe.FindSubmatch(head); len(m) > 1 {
			charset = string(m[1])
		}
	}

	charset = strings.ToLower(strings.TrimSpace(strings.Trim(charset, `"'`)))
	switch charset {
	case "gbk", "gb2312", "gb18030", "x-gbk":
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(body); err == nil {
			return decoded
		}
		return body
	}

	// Unknown/missing/utf-8 declaration but invalid UTF-8 bytes: legacy
	// Chinese text is the common case for this scanner.
	if isTextLike(contentType) {
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(body); err == nil {
			return decoded
		}
	}
	return body
}

func isTextLike(contentType string) bool {
	ct := strings.ToLower(contentType)
	return ct == "" || strings.Contains(ct, "text/") || strings.Contains(ct, "html") ||
		strings.Contains(ct, "javascript") || strings.Contains(ct, "json") || strings.Contains(ct, "xml")
}

func extractTitle(body []byte) string {
	matches := titleRe.FindSubmatch(body)
	if len(matches) <= 1 {
		return ""
	}
	title := tagRe.ReplaceAllString(string(matches[1]), " ")
	title = html.UnescapeString(title)
	return strings.TrimSpace(strings.Join(strings.Fields(title), " "))
}

func normalizeURL(rawURL string) (string, error) {
	// If no scheme, add one
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return rawURL, fmt.Errorf("no host found")
	}
	return u.String(), nil
}
