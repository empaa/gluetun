package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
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

// confPeer holds the WireGuard peer data extracted from a .conf file.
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
	client *http.Client
}

// newAPIClient loads cookies from the Playwright storageState JSON file at cookieFile
// and returns an apiClient whose http.Client jar is pre-loaded with the .ovpn.com cookies.
func newAPIClient(client *http.Client, cookieFile string) (*apiClient, error) {
	data, err := os.ReadFile(cookieFile)
	if err != nil {
		return nil, fmt.Errorf("reading cookie file: %w", err)
	}
	var ss storageState
	if err := json.Unmarshal(data, &ss); err != nil {
		return nil, fmt.Errorf("parsing cookie file: %w", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("creating cookie jar: %w", err)
	}

	u, err := url.Parse(ovpnBaseURL)
	if err != nil {
		return nil, fmt.Errorf("parsing base URL: %w", err)
	}

	var httpCookies []*http.Cookie
	for _, c := range ss.Cookies {
		domain := strings.TrimPrefix(c.Domain, ".")
		if !strings.HasSuffix(domain, ovpnCookieDomain) {
			continue
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		httpCookies = append(httpCookies, &http.Cookie{
			Name:  c.Name,
			Value: c.Value,
			Path:  path,
		})
	}
	jar.SetCookies(u, httpCookies)

	// Clone the client to avoid mutating the caller's client.
	cloned := *client
	cloned.Jar = jar
	return &apiClient{client: &cloned}, nil
}

// prime performs a GET to the configurations page, letting the server refresh
// the session. It returns the XSRF-TOKEN cookie value for use as X-XSRF-TOKEN.
func (c *apiClient) prime(ctx context.Context) (xsrf string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ovpnConfigurationsURL, nil)
	if err != nil {
		return "", fmt.Errorf("building prime request: %w", err)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("priming session: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	u, _ := url.Parse(ovpnBaseURL)
	for _, cookie := range c.client.Jar.Cookies(u) {
		if cookie.Name == ovpnXSRFCookieName {
			return cookie.Value, nil
		}
	}
	return "", fmt.Errorf("XSRF-TOKEN cookie not found after priming: session cookie may be stale")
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

// fetchConfigZip POSTs to the configurations endpoint and returns the raw ZIP bytes.
func (c *apiClient) fetchConfigZip(ctx context.Context, xsrf, publicKey string) ([]byte, error) {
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
		return nil, fmt.Errorf("building config zip request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-XSRF-TOKEN", xsrf)
	req.Header.Set("Referer", ovpnConfigurationsURL)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching config zip: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading config zip response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("config zip HTTP %d: %.200s", resp.StatusCode, respBody)
	}
	// Detect HTML response (means auth/headers wrong) — ZIP starts with PK\x03\x04.
	if len(respBody) < 4 || respBody[0] != 'P' || respBody[1] != 'K' || respBody[2] != 0x03 || respBody[3] != 0x04 {
		ct := resp.Header.Get("Content-Type")
		return nil, fmt.Errorf("expected zip but got Content-Type %q (auth or headers wrong): %.200s", ct, respBody)
	}
	return respBody, nil
}

// parseConfigZip parses an uncompressed (store) ZIP of WireGuard .conf files
// and extracts the [Peer] Endpoint and PublicKey from each.
func parseConfigZip(b []byte) ([]confPeer, error) {
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("opening zip: %w", err)
	}
	var peers []confPeer
	for _, f := range r.File {
		if !strings.HasSuffix(f.Name, ".conf") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("opening %s: %w", f.Name, err)
		}
		content, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", f.Name, err)
		}
		peer, err := parseConfPeer(content)
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", f.Name, err)
		}
		peers = append(peers, peer)
	}
	return peers, nil
}

// parseConfPeer extracts the [Peer] section from a WireGuard .conf file.
func parseConfPeer(content []byte) (confPeer, error) {
	var p confPeer
	inPeer := false
	for _, rawLine := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "[Peer]" {
			inPeer = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inPeer = false
			continue
		}
		if !inPeer {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "PublicKey":
			p.wgPubKey = value
		case "Endpoint":
			host, portStr, err := splitHostPort(value)
			if err != nil {
				return confPeer{}, fmt.Errorf("parsing Endpoint %q: %w", value, err)
			}
			portNum, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return confPeer{}, fmt.Errorf("parsing Endpoint port %q: %w", portStr, err)
			}
			p.host = host
			p.port = uint16(portNum)
		}
	}
	if p.host == "" {
		return confPeer{}, fmt.Errorf("no Endpoint found in [Peer] section")
	}
	if p.wgPubKey == "" {
		return confPeer{}, fmt.Errorf("no PublicKey found in [Peer] section")
	}
	return p, nil
}

// splitHostPort splits "host:port" for WireGuard endpoint strings.
func splitHostPort(endpoint string) (host, port string, err error) {
	lastColon := strings.LastIndex(endpoint, ":")
	if lastColon < 0 {
		return "", "", fmt.Errorf("no colon in %q", endpoint)
	}
	return endpoint[:lastColon], endpoint[lastColon+1:], nil
}
