# OVPN.com harvester — HTTP contract (discovered 2026-06-30)

Reverse-engineered from a live authenticated session. OVPN.com has **no public
API**; the login form is **hCaptcha-gated**, so unattended username/password login
is impossible. The harvester therefore authenticates with a **long-lived
`remember_web_*` cookie** captured once from a manual login.

## ⬆ CORRECTIONS (live-verified 2026-06-30 — SUPERSEDE the zip description below)

1. **Response is JSON, not a zip.** Sent as an XHR with `Accept: application/json` (+
   `X-XSRF-TOKEN`), `POST /account/wireguard/configurations` returns JSON:
   `{"keys":[{"key":"<server wg pubkey>","endpoint":"<host-or-ip>:9929","name":"mma01.conf"}, ...96...], "ipv4":..., "ipv6":..., "dns":..., "publicIp":...}`.
   Parse `keys[]` directly — **no `archive/zip`**. Fixture: `testdata/keys_sample.json`.
2. **`remote` controls endpoint form:** `"default"` → `endpoint = vpnNN.prd.<city>.ovpn.com:9929`
   (hostname; join the datacenters API on it for country); `"ips"` → `endpoint = <IP>:9929` (raw
   IP; skips DNS). Port always **9929**. `name` ("mma01.conf") is a stable per-server id.
3. **The 403 was a Go cookie-auth bug, NOT a stale cookie.** The SAME cookies authenticate
   from the browser (GET configurations → 200; POST → 200 JSON). Robust fix: set the `Cookie`
   header explicitly from ALL `.ovpn.com` cookies in `secrets/ovpn-storage.json` AND
   `X-XSRF-TOKEN` = url-decoded `XSRF-TOKEN` cookie value, rather than relying only on jar
   domain/`__Secure-` handling. Keep a prime GET (carries `remember_web`) for session refresh.
4. **Chosen shape:** `remote:"default"` (hostname) + datacenters join for country + gluetun
   `ParallelResolver` for IPs. (Alt `remote:"ips"` to skip the resolver — documented, not used.)

---

## Authentication

- **Login is NOT automatable** (hCaptcha on `https://www.ovpn.com/en/account/login`).
- Durable credential: the **`remember_web_<hash>`** cookie (domain `.ovpn.com`,
  httpOnly, ~400-day expiry). Captured once via a manual login with "Remember me"
  and stored in the gitignored session file `secrets/ovpn-storage.json`
  (Playwright `storageState` format: `{cookies:[...], origins:[...]}`).
- Short-lived companions (re-issued automatically when the remember cookie is
  presented): `__Secure-ovpn_session` and `XSRF-TOKEN` (both ~2h).
- **Harvester auth flow per run:**
  1. Load the `remember_web_*` (and any other `.ovpn.com`) cookies into a cookie jar.
  2. `GET https://www.ovpn.com/account/wireguard/configurations` — Laravel sees the
     remember cookie, authenticates, and Set-Cookies a fresh `__Secure-ovpn_session`
     + `XSRF-TOKEN`. (Follow redirects; keep the jar.)
  3. Read the `XSRF-TOKEN` cookie value — it is sent back as the `X-XSRF-TOKEN`
     request header on the POST (Laravel decrypts and matches it).

## Endpoint 1 — datacenter / server metadata (GET, JSON)

```
GET https://www.ovpn.com/account/wireguard/datacenters?addon=standard
Accept: application/json
Cookie: <jar>
```
Response `{"data": [ Datacenter ]}` where Datacenter =
```
{ "id":4, "city":"Malmö", "slug":"malmo", "country_code":"SE", "country":"Sweden",
  "servers": [ { "id":10, "name":"VPN01", "load":3, "online":true,
                 "ptr":"vpn01.prd.malmo.ovpn.com",
                 "openvpn_port":20001, "wireguard_port":30001 } ] }
```
Provides **country / country_code / city** keyed by server hostname (`ptr`). NOTE:
the per-server `wireguard_port` here (e.g. 30001) is NOT the port used in generated
configs — see Endpoint 2. Sample saved as `testdata/datacenters_sample.json`.

## Endpoint 2 — config generation (POST, JSON → ZIP)

```
POST https://www.ovpn.com/account/wireguard/configurations
Content-Type: application/json
Accept: application/json, text/plain, */*
X-XSRF-TOKEN: <value of the XSRF-TOKEN cookie>
X-CSRF-TOKEN: <40-char csrf token; also accepted — optional if X-XSRF-TOKEN sent>
Referer: https://www.ovpn.com/account/wireguard/configurations
Cookie: <jar>

{"country":"all","datacenter":"all","server":"all",
 "key":"<your WireGuard PUBLIC key>","dns":"default","remote":"default","platform":null}
```
- `country/datacenter/server = "all"` → **every server in one request**.
- `key` = the public key registered on the account (any registered key works; the
  *server* public keys returned are identical regardless of which client key is used).
- `remote`: `"default"` → Endpoint is a hostname; `"ips"` → Endpoint is an IP
  (avoids DNS resolution). Confirm `"ips"` output shape in T4.
- **The right headers are mandatory.** A bare `fetch` without `X-XSRF-TOKEN` /
  `Accept: application/json` returns the page HTML (200), not the zip.

Response: a **ZIP** (`compression=store`, i.e. uncompressed) named
`ovpn-wireguard.zip`, containing one `.conf` per server (~96). Each `.conf`:
```
[Interface]
PrivateKey = __PRIVATE_KEY__            ← placeholder; we supply our own private key at runtime
Address = <account-assigned, identical across servers>
DNS = <account DNS>

[Peer]
PublicKey = e8Lkh1zZYbHmljDMMmvErVpvfRnrB4bWrHCvQmDvUDE=   ← the SERVER's WireGuard public key
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn01.prd.malmo.ovpn.com:9929                    ← host : 9929 (universal WG port)
```
Scrubbed samples: `testdata/malmo_vpn01.conf`, `testdata/vienna_vpn44.conf`.

## Building `[]models.Server` (the `serverEntry` mapping)

For each `.conf` in the zip:
- `WgPubKey` = `[Peer] PublicKey`.
- `Endpoint` host = `vpnNN.prd.<city>.ovpn.com`; **port is 9929** (matches the plan's
  `NewConnectionDefaults(0,0,9929)`). `cityFromHostname` (Task 2) yields the city slug.
- `IPs`: either request `remote:"ips"` (Endpoint becomes an IP), or DNS-resolve the
  hostname with gluetun's `common.ParallelResolver`.
- `Country` / `City` / country_code: join the Endpoint host to the datacenters `ptr`
  to pull `country` (+ `city`) from Endpoint 1. (`country` needed for `SERVER_COUNTRIES`.)

## Key facts / gotchas

- Universal WireGuard endpoint port = **9929** (NOT the datacenters `wireguard_port`).
- The zip is `store` (uncompressed) — `.conf` text is plaintext in the bytes.
- "Visa konfig" (show) is single-server only; bulk = "Ladda ner" (download) = this POST.
- Server public keys are **public** (same for everyone) → safe in fixtures/servers.json.
  The account `Address`/`DNS` in `[Interface]` are account-specific → scrubbed in fixtures.
