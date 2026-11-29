# caddy-crlgate

A Caddy client certificate verifier that rejects revoked certificates during the TLS handshake. It reads your CA's CRL file from disk on every handshake, so a revocation takes effect on the next connection: no reload, no polling, no sync job.

## Motivation

Caddy checks client certificates against a trust pool, but not for revocation. The usual workarounds are all heavier than the problem:

- **`verifier leaf` allowlist.** Some job has to export every active certificate and reload Caddy on each change, by polling or by watching the CA. With VaulTLS, that job also needs admin credentials and has to download every PKCS#12 bundle, private keys included, just to read the public certificates.
- **HTTP-level checks** (`forward_auth`, header matching). A revoked client still completes the TLS handshake and reaches HTTP.
- **General CRL/OCSP plugins.** These fetch over the network and handle caching and freshness, which is a lot more code to trust.

Self-hosted CAs like [VaulTLS](https://github.com/7ritn/VaulTLS) already write a signed CRL to disk whenever you revoke a certificate. crlgate uses the CA for issuance and that file for revocation:

- New certificates work immediately, because the CA is trusted.
- Revoked certificates fail the handshake from the next connection on.
- The handshake is the trigger, so there's no watcher or timer.

## How it works

On every handshake with a verified client chain, crlgate checks each certificate in the chain except the trust anchor:

1. It reads the configured CRL files. Parsing is cached by file content.
2. It uses the CRLs that are issued under the certificate's issuer name and signed by that issuer.
3. It rejects the handshake if any of those CRLs lists the certificate's serial number.

It **fails closed**. A certificate that no CRL covers is rejected, for example while its issuer's CRL file is missing, truncated or signed by someone else. A broken CRL never fails Caddy's config load, so other sites keep running.

`NextUpdate` is ignored. The file is the issuer's live state, not a cached copy, and VaulTLS only rewrites its CRL when something is revoked, so its `NextUpdate` is routinely in the past.

## Security model

crlgate can only reject: Caddy calls it only after Go's `crypto/tls` has verified the client's chain against the `trust_pool`: signature, validity period and client auth usage. A certificate that fails that check aborts the handshake before crlgate runs.

So the worst a bug in crlgate can do is:

- let a revoked but otherwise valid certificate through, or
- deny service, by rejecting valid certificates or crashing Caddy.

It can never admit a certificate your CA didn't issue.

## Build

```sh
xcaddy build --with github.com/patte/caddy-crlgate
```

You can also use the [Dockerfile](Dockerfile), which builds a Caddy image with the module included.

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

## With VaulTLS

VaulTLS keeps two public files per CA in its data directory (`/app/data`):

- `ca/ca-<id>.pem`: the CA certificate.
- `crl/crl-<id>.crl`: the CRL (DER), rewritten on every revocation.

`<id>` is the CA's ID in VaulTLS; the first CA is `1`. Mount only these two directories into Caddy, read-only, and never the database. Caddy needs the CA file at startup, so set VaulTLS up before starting Caddy with this config.

Docker Compose (needs Docker Engine 26 or later for volume `subpath`):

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

Rootful Podman Quadlet. Podman 5.2 doesn't support volume subpaths, so bind-mount the volume's host path instead. `podman volume inspect systemd-vaultls --format '{{.Mountpoint}}'` shows the path.

```ini
[Container]
Volume=/var/lib/containers/storage/volumes/systemd-vaultls/_data/ca:/vaultls/ca:ro
Volume=/var/lib/containers/storage/volumes/systemd-vaultls/_data/crl:/vaultls/crl:ro
```

### Usage

1. **Add a device.** Create a client certificate in VaulTLS on the CA that Caddy trusts, and install the `.p12` on the device. It is accepted right away.
2. **Cut a device off.** Click **Revoke** in VaulTLS. The device's next handshake is rejected.
3. **Clean up (optional).** Delete the certificate after revoking it. Deleting alone does not revoke, by VaulTLS's design. Also, VaulTLS releases up to v1.4.1 leave deleted certificates out of the next CRL they write, which effectively un-revokes them. [#280](https://github.com/7ritn/VaulTLS/pull/280) fixes this but isn't released yet, so until it is, don't delete revoked certificates.

## Caveats

- **Open connections stay open.** Revocation is checked on new handshakes only, so existing HTTP/2 or WebSocket connections are not closed. Session resumption is not a bypass: Caddy runs verifiers on resumed connections and disables session tickets when client auth is configured.
- **Brief false rejections are possible.** VaulTLS rewrites the CRL in place, not atomically. A handshake that lands mid-write is rejected, and the next one succeeds.
- **The trust anchor isn't checked.** It is trusted as configured, so no CRL is consulted for it.
- **Small, local CRLs only.** Files are read on every handshake. That suits a few KB from a local CA, not large public CRLs.

## Development

```sh
make lint test    # unit tests
make integration  # Docker: VaulTLS + Caddy with crlgate, end to end
```

The integration test starts VaulTLS and a Caddy built from this repo. It then drives the certificate lifecycle through VaulTLS's API and checks every handshake with curl:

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
