package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	ovpnBaseURL           = "https://www.ovpn.com"
	ovpnConfigurationsURL = ovpnBaseURL + "/account/wireguard/configurations"
	ovpnDatacentersURL    = ovpnBaseURL + "/account/wireguard/datacenters?addon=standard"
	ovpnCookieDomain      = "ovpn.com"
	ovpnXSRFCookieName    = "XSRF-TOKEN"
)

// location holds the geographic metadata for a server.
type location struct {
	country     string
	countryCode string
	city        string
}

// confPeer holds the WireGuard peer data extracted from the keys JSON.
type confPeer struct {
	host     string
	port     uint16
	wgPubKey string
}

// storageStateCookie mirrors the JSON structure of a Playwright storageState cookie entry.
type storageStateCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}

type storageState struct {
	Cookies []storageStateCookie `json:"cookies"`
}

type apiClient struct {
	client    *http.Client
	cookies   []storageStateCookie // all .ovpn.com cookies from the storage state
	xsrfToken string               // url-decoded XSRF-TOKEN value (updated after prime)
}

// newAPIClient loads cookies from the Playwright storageState JSON file at cookieFile and
// returns an apiClient that sends cookies explicitly via the Cookie header (no cookiejar).
func newAPIClient(client *http.Client, cookieFile string) (*apiClient, error) {
	data, err := os.ReadFile(cookieFile)
	if err != nil {
		return nil, fmt.Errorf("reading cookie file: %w", err)
	}
	var ss storageState
	if err := json.Unmarshal(data, &ss); err != nil {
		return nil, fmt.Errorf("parsing cookie file: %w", err)
	}

	// Filter to exact ovpn.com and *.ovpn.com cookies only.
	var filtered []storageStateCookie
	for _, c := range ss.Cookies {
		domain := strings.TrimPrefix(c.Domain, ".")
		if domain == ovpnCookieDomain || strings.HasSuffix(domain, "."+ovpnCookieDomain) {
			filtered = append(filtered, c)
		}
	}

	// Extract the initial XSRF-TOKEN (url-decoded) from the stored cookies.
	xsrf := ""
	for _, c := range filtered {
		if c.Name == ovpnXSRFCookieName {
			decoded, err := url.QueryUnescape(c.Value)
			if err != nil {
				// Value may not be URL-encoded; use as-is.
				xsrf = c.Value
			} else {
				xsrf = decoded
			}
			break
		}
	}

	// Clone the client without a jar — we manage cookies explicitly via Cookie headers.
	cloned := *client
	cloned.Jar = nil

	return &apiClient{
		client:    &cloned,
		cookies:   filtered,
		xsrfToken: xsrf,
	}, nil
}

// cookieHeader returns all stored .ovpn.com cookies as "name=value; name2=value2; ...".
func (c *apiClient) cookieHeader() string {
	parts := make([]string, 0, len(c.cookies))
	for _, ck := range c.cookies {
		parts = append(parts, ck.Name+"="+ck.Value)
	}
	return strings.Join(parts, "; ")
}

// updateCookie replaces the stored value for a cookie by name, or appends a new entry.
func (c *apiClient) updateCookie(name, value string) {
	for i, ck := range c.cookies {
		if ck.Name == name {
			c.cookies[i].Value = value
			return
		}
	}
	c.cookies = append(c.cookies, storageStateCookie{Name: name, Value: value})
}

// prime performs a GET to the configurations page so the server can refresh the session
// via the remember_web cookie. It captures any refreshed XSRF-TOKEN from Set-Cookie.
func (c *apiClient) prime(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ovpnConfigurationsURL, nil)
	if err != nil {
		return fmt.Errorf("building prime request: %w", err)
	}
	req.Header.Set("Cookie", c.cookieHeader())

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("priming session: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	// Capture any refreshed cookies from the Set-Cookie response headers,
	// preferring a new XSRF-TOKEN over the one loaded from storage.
	for _, cookie := range resp.Cookies() {
		c.updateCookie(cookie.Name, cookie.Value)
		if cookie.Name == ovpnXSRFCookieName {
			decoded, err := url.QueryUnescape(cookie.Value)
			if err != nil {
				c.xsrfToken = cookie.Value
			} else {
				c.xsrfToken = decoded
			}
		}
	}

	if c.xsrfToken == "" {
		return fmt.Errorf("XSRF-TOKEN cookie not found after priming: session cookie may be stale")
	}
	return nil
}

// datacenterResponse mirrors the JSON structure of the /datacenters endpoint.
type datacenterResponse struct {
	Data []struct {
		City        string `json:"city"`
		Slug        string `json:"slug"`
		CountryCode string `json:"country_code"`
		Country     string `json:"country"`
		Servers     []struct {
			PTR string `json:"ptr"`
		} `json:"servers"`
	} `json:"data"`
}

// fetchDatacenters fetches server metadata and returns a map from hostname (ptr) to location.
func (c *apiClient) fetchDatacenters(ctx context.Context) (map[string]location, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ovpnDatacentersURL, nil)
	if err != nil {
		return nil, fmt.Errorf("building datacenters request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cookie", c.cookieHeader())

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching datacenters: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading datacenters response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("datacenters HTTP %d: %s", resp.StatusCode, body)
	}

	return parseDatacenters(body)
}

// parseDatacenters is the pure (testable) parser for the datacenters JSON body.
func parseDatacenters(body []byte) (map[string]location, error) {
	var dr datacenterResponse
	if err := json.Unmarshal(body, &dr); err != nil {
		return nil, fmt.Errorf("parsing datacenters JSON: %w", err)
	}
	result := make(map[string]location)
	for _, dc := range dr.Data {
		loc := location{
			country:     dc.Country,
			countryCode: dc.CountryCode,
			city:        dc.City,
		}
		for _, srv := range dc.Servers {
			if srv.PTR != "" {
				result[srv.PTR] = loc
			}
		}
	}
	return result, nil
}

// configRequest is the JSON body for the POST /configurations endpoint.
type configRequest struct {
	Country    string  `json:"country"`
	Datacenter string  `json:"datacenter"`
	Server     string  `json:"server"`
	Key        string  `json:"key"`
	DNS        string  `json:"dns"`
	Remote     string  `json:"remote"`
	Platform   *string `json:"platform"`
}

// fetchConfigJSON POSTs to the configurations endpoint and returns the raw JSON bytes.
func (c *apiClient) fetchConfigJSON(ctx context.Context, publicKey string) ([]byte, error) {
	payload := configRequest{
		Country:    "all",
		Datacenter: "all",
		Server:     "all",
		Key:        publicKey,
		DNS:        "default",
		Remote:     "default",
		Platform:   nil,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshalling config request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ovpnConfigurationsURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("building config request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-XSRF-TOKEN", c.xsrfToken)
	req.Header.Set("Referer", ovpnConfigurationsURL)
	req.Header.Set("Cookie", c.cookieHeader())

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching config JSON: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading config response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config HTTP %d: %.200s", resp.StatusCode, respBody)
	}
	// Detect non-JSON response (HTML means auth or headers wrong) — JSON starts with '{'.
	if len(respBody) == 0 || respBody[0] != '{' {
		ct := resp.Header.Get("Content-Type")
		return nil, fmt.Errorf("expected JSON but got Content-Type %q (auth or headers wrong): %.200s", ct, respBody)
	}
	return respBody, nil
}

// keysResponse mirrors the JSON structure of the POST /configurations endpoint.
type keysResponse struct {
	Keys []struct {
		Key      string `json:"key"`
		Endpoint string `json:"endpoint"`
		Name     string `json:"name"`
	} `json:"keys"`
}

// parseKeys parses the JSON body from the POST /configurations endpoint and returns
// one confPeer per server entry, splitting endpoint into host+port.
func parseKeys(jsonBody []byte) ([]confPeer, error) {
	var kr keysResponse
	if err := json.Unmarshal(jsonBody, &kr); err != nil {
		return nil, fmt.Errorf("parsing keys JSON: %w", err)
	}
	peers := make([]confPeer, 0, len(kr.Keys))
	for _, k := range kr.Keys {
		host, portStr, err := splitHostPort(k.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("parsing endpoint %q: %w", k.Endpoint, err)
		}
		portNum, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("parsing port %q: %w", portStr, err)
		}
		if k.Key == "" {
			return nil, fmt.Errorf("empty key for endpoint %q", k.Endpoint)
		}
		peers = append(peers, confPeer{
			host:     host,
			port:     uint16(portNum),
			wgPubKey: k.Key,
		})
	}
	return peers, nil
}

// splitHostPort splits "host:port" on the last colon (handles IPv6 and hostnames).
func splitHostPort(endpoint string) (host, port string, err error) {
	lastColon := strings.LastIndex(endpoint, ":")
	if lastColon < 0 {
		return "", "", fmt.Errorf("no colon in %q", endpoint)
	}
	return endpoint[:lastColon], endpoint[lastColon+1:], nil
}
