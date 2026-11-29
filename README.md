# caddy-crlgate

A Caddy client certificate verifier that rejects revoked certificates during the TLS handshake. It reads your CA's CRL file from disk on every handshake, so a revocation takes effect on the next connection: no reload, no polling, no sync job.

## How it works

Caddy checks client certificates against a trust pool, but not for revocation. Self-hosted CAs like [VaulTLS](https://github.com/7ritn/VaulTLS) already write a signed CRL to disk whenever you revoke a certificate. crlgate uses that file: new certificates work immediately because the CA is trusted, and revoked certificates fail their next handshake.

On every handshake with a verified client chain, crlgate reads the configured CRL files (caching parsing by file content, or with [`watch`](#watching-for-changes) only after a change) and checks each certificate except the trust anchor. It uses CRLs matching the certificate's issuer name and signed by that issuer, rejecting the handshake if any lists the certificate's serial number. If the client has several verified chains, for example because both a root and its intermediate are trusted, one passing chain is enough.

It **fails closed**: a certificate with no covering CRL is rejected, including when its issuer's CRL is missing, truncated, signed by someone else, or carries a critical extension. Critical extensions (delta CRLs, issuing distribution points, indirect entries) can narrow what a CRL covers, and crlgate doesn't support them. Broken CRLs don't fail Caddy's config load, so other sites keep running. `NextUpdate` is ignored: the file is the issuer's live state, and VaulTLS only rewrites it on revocation, so that date is routinely in the past.

crlgate **can only reject**. It runs after Go's `crypto/tls` verifies the client's chain against Caddy's `trust_pool`, including signatures, validity periods and client auth usage. A bug could let a revoked but otherwise valid certificate through or deny service (including by crashing Caddy), but cannot admit a certificate your CA didn't issue.

<details>
<summary>Alternative approaches</summary>

The usual workarounds are all heavier than the problem:

- **`verifier leaf` allowlist.** Some job has to export every active certificate and reload Caddy on each change, by polling or by watching the CA. With VaulTLS, that job also needs admin credentials and has to download every PKCS#12 bundle, private keys included, just to read the public certificates.
- **HTTP-level checks** (`forward_auth`, header matching). A revoked client still completes the TLS handshake and reaches HTTP.
- **General CRL/OCSP plugins.** These fetch over the network and handle caching and freshness, which is a lot more code to trust.

</details>

## Caveats

- **Open connections stay open.** Revocation is checked on new handshakes only, so existing HTTP/2 or WebSocket connections are not closed. Session resumption is not a bypass: Caddy runs verifiers on resumed connections and disables session tickets when client auth is configured.
- **Brief false rejections are possible.** VaulTLS rewrites the CRL in place, not atomically. A handshake that lands mid-write is rejected, and the next one succeeds.
- **The trust anchor isn't checked.** It is trusted as configured, so no CRL is consulted for it. That includes an intermediate you add to `trust_pool`: revoking it in its parent's CRL has no effect while it's trusted directly.
- **Small, local CRLs only.** Files are read on every handshake, or with `watch` on every change. That suits a few KB from a local CA, not large public CRLs.

## Build

```sh
xcaddy build --with github.com/patte/caddy-crlgate
```

You can also use the [Dockerfile](Dockerfile), which builds a Caddy image with the module included:

```sh
docker build -t localhost/caddy:latest .
```

## Configure

```caddyfile
app.example.com {
	tls {
		client_auth {
			mode require_and_verify
			trust_pool file /vaultls/ca/ca-1.pem
			verifier crlgate /vaultls/crl/crl-1.crl
		}
	}
	reverse_proxy app:8080
}
```

`verifier crlgate` accepts several files, e.g. for a root and an intermediate CA, or for a renewed CA alongside its predecessor. Each file can be DER or PEM. In JSON:

```json
{ "verifier": "crlgate", "crl_files": ["/vaultls/crl/crl-1.crl"] }
```

### Watching for changes

By default, crlgate reads the CRL files on every handshake. With `watch` (`"watch": true` in JSON), it reads a file only after the filesystem reports a change in its directory, through inotify on Linux:

```caddyfile
verifier crlgate /vaultls/crl/crl-1.crl {
	watch
}
```

Revocations still take effect right away, as long as the notification arrives. It does when the CA writes on the same machine, including from another container with the directory mounted, and when a symlink in the directory is swapped, as Kubernetes does for ConfigMaps. It doesn't when the file is written from another machine (NFS, SMB) or from outside a VM (Docker Desktop bind mounts). If crlgate can't watch a directory, or loses track of changes (for example because the directory was removed), it logs why and goes back to reading the files on every handshake.

## With VaulTLS

VaulTLS keeps two public files per CA in its data directory (`/app/data`):

- `ca/ca-<id>.pem`: the CA certificate.
- `crl/crl-<id>.crl`: the CRL (DER), rewritten on every revocation.

`<id>` is the CA's ID in VaulTLS; the first CA is `1`. Mount only these two directories into Caddy, read-only. Caddy needs the CA file at startup, so set VaulTLS up before starting Caddy with this config.

### Docker Compose

needs Docker Engine 26 or later for volume `subpath`:

```yaml
services:
  vaultls:
    image: ghcr.io/7ritn/vaultls:v1.4.1
    volumes:
      - vaultls-data:/app/data
  caddy:
    image: your-caddy-with-crlgate
    volumes:
      - type: volume
        source: vaultls-data
        target: /vaultls/ca
        read_only: true
        volume: { subpath: ca }
      - type: volume
        source: vaultls-data
        target: /vaultls/crl
        read_only: true
        volume: { subpath: crl }
```

### Podman Quadlet

Rootful, with bind mounts under `/apps`. Caddy and VaulTLS share a network. Caddy serves the VaulTLS UI and reads VaulTLS's `ca/` and `crl/` directories read-only.

First, build the Caddy image from a checkout of this repository:

```sh
sudo podman build -t localhost/caddy:latest .
```

`/etc/containers/systemd/caddy.network` (the apps behind Caddy join it too):

```ini
[Network]
```

`/etc/containers/systemd/vaultls.container`. The data directory is labeled shared (`:z`) so that Caddy can read it on SELinux hosts:

```ini
[Unit]
Description=VaulTLS

[Container]
ContainerName=vaultls
Image=ghcr.io/7ritn/vaultls:v1.4.1
Network=caddy.network
Volume=/apps/vaultls/data:/app/data:z
Secret=vaultls-api-secret,target=VAULTLS_API_SECRET
Environment=VAULTLS_URL=https://vaultls.example.com/

[Install]
WantedBy=multi-user.target
```

`/etc/containers/systemd/caddy.container`:

```ini
[Unit]
Description=Caddy

[Container]
ContainerName=caddy
Image=localhost/caddy:latest
Network=caddy.network
PublishPort=80:80
PublishPort=443:443
PublishPort=443:443/udp
Volume=/apps/caddy/Caddyfile:/etc/caddy/Caddyfile:ro,Z
Volume=/apps/caddy/data:/data:Z
Volume=/apps/caddy/config:/config:Z
Volume=/apps/vaultls/data/ca:/vaultls/ca:ro
Volume=/apps/vaultls/data/crl:/vaultls/crl:ro

[Install]
WantedBy=multi-user.target
```

`/apps/caddy/Caddyfile`:

```caddyfile
(mtls) {
	tls {
		client_auth {
			mode require_and_verify
			trust_pool file /vaultls/ca/ca-1.pem
			verifier crlgate /vaultls/crl/crl-1.crl
		}
	}
}

vaultls.example.com {
	reverse_proxy vaultls:80
}

app.example.com {
	import mtls
	respond "hello {tls_client_subject}"
}

files.example.com {
	import mtls
	reverse_proxy files:8080
}
```

The first start takes two rounds, for two reasons:

- VaulTLS creates `ca/` and `crl/` only during its setup, and Podman won't bind-mount directories that don't exist. So create them up front.
- Caddy won't start while `ca-1.pem` is missing, but the VaulTLS setup page is served through Caddy. So start Caddy without the mTLS sites first.

```sh
sudo mkdir -p /apps/caddy/data /apps/caddy/config /apps/vaultls/data/ca /apps/vaultls/data/crl
openssl rand -base64 32 | sudo podman secret create vaultls-api-secret -
sudo systemctl daemon-reload
```

1. Comment out the sites that `import mtls`, then run `sudo systemctl start vaultls caddy`.
2. Set up VaulTLS at `https://vaultls.example.com`. This creates CA `1` and its two files.
3. Uncomment those sites, then run `sudo systemctl restart caddy`.

### Usage

1. **Add a device.** Create a client certificate in VaulTLS on the CA that Caddy trusts, and install the `.p12` on the device. It is accepted right away.
2. **Cut a device off.** Click **Revoke** in VaulTLS. The device's next handshake is rejected.
3. **Clean up (optional).** Delete the certificate after revoking it. Deleting alone does not revoke, by VaulTLS's design. Also, VaulTLS releases up to v1.4.1 leave deleted certificates out of the next CRL they write, which effectively un-revokes them. [#280](https://github.com/7ritn/VaulTLS/pull/280) fixes this but isn't released yet, so until it is, don't delete revoked certificates.

## Development

```sh
make lint test    # unit tests
make integration  # Docker: VaulTLS + Caddy with crlgate, end to end
```

The integration test starts VaulTLS and a Caddy built from this repo. It then drives the certificate lifecycle through VaulTLS's API and checks every handshake with curl, against one site that reads the CRL on every handshake and one with `watch`:

```
== Caddy started: certificate lifecycle
  ✓ public site, no client certificate: HTTP 200 "public"
  ✓ no client certificate: TLS rejected (tlsv13 alert certificate required)
  ✓ alice, issued after Caddy started: HTTP 200 "hello CN=alice"
  ✓ mallory: TLS rejected (tlsv1 alert unknown ca)
  ✓ alice, right after revoking her: TLS rejected (tls alert bad certificate)
  ✓ bob, unaffected: HTTP 200 "hello CN=bob"
  ✓ alice, after deleting her: TLS rejected (tls alert bad certificate)
  ✓ alice, on the rewritten CRL: TLS rejected (tls alert bad certificate)
  ✓ carol, issued after the revocations: HTTP 200 "hello CN=carol"
== VaulTLS stopped, Caddy restarted
  ✓ alice: TLS rejected (tls alert bad certificate)
  ✓ carol: HTTP 200 "hello CN=carol"
```

By default it runs against VaulTLS `dev`, pinned by digest, because that build includes #280. Set `VAULTLS_IMAGE` to test another version, and `KEEP=1` to leave the containers running afterwards.

## License

Apache 2.0
