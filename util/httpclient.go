// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package util

import (
	"crypto/tls"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"time"
)

type httpClientKey struct {
	timeout      int
	maxRedirects int
	withCookies  bool
	unsafe       bool
	proxy        string
}

var clients sync.Map

func GetHTTPClient(timeoutSec int, proxyURL string) *http.Client {
	return GetHTTPClientConfig(timeoutSec, 5, false, true, proxyURL)
}

func GetHTTPClientConfig(timeoutSec, maxRedirects int, withCookies, unsafe bool, proxyURL string) *http.Client {
	key := httpClientKey{
		timeout:      timeoutSec,
		maxRedirects: maxRedirects,
		withCookies:  withCookies,
		unsafe:       unsafe,
		proxy:        proxyURL,
	}
	if client, ok := clients.Load(key); ok {
		return client.(*http.Client)
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: unsafe},
		DisableCompression:  true,
		DisableKeepAlives:   true,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,
	}

	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			transport.Proxy = http.ProxyURL(u)
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSec) * time.Second,
	}

	if maxRedirects >= 0 {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if maxRedirects == 0 || len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}

	if withCookies {
		jar, _ := cookiejar.New(nil)
		client.Jar = jar
	}

	clients.Store(key, client)
	return client
}
