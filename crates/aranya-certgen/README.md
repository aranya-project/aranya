# aranya-certgen

A CLI tool for generating root CA certificates and signed certificates.

All generated keys currently use **P-256 ECDSA** (NIST P-256 / secp256r1 curve with ECDSA signatures).
The crypto implementation may change in the future based on best practices (e.g. switching to HPKE).

## Building

```bash
cargo build --release -p aranya-certgen
```

The binary will be at `target/release/aranya-certgen`.

## Usage

### Create a Root CA

```bash
aranya-certgen ca --cn "My Company CA"
```

### Create a Signed Certificate

```bash
aranya-certgen signed ca --cn webserver
```

### Create a Certificate Valid for Several Addresses

```bash
aranya-certgen signed ca --cn device1 \
    --ip 10.0.0.5 --ip fd00::5 \
    --dns device1.example.com --dns device1.local
```

## Commands

### `aranya-certgen ca`

Create a new root Certificate Authority (CA) with a P-256 ECDSA private key.

| Option | Description | Default |
|--------|-------------|---------|
| `--cn <NAME>` | Common Name (CN) for the root CA | required |
| `-o, --output <PATH>` | Output path prefix (creates {output}.crt.pem and {output}.key.pem) | `ca` |
| `--days <DAYS>` | Validity period in days | `365` |
| `-p` | Create parent directories if they don't exist | — |
| `-f, --force` | Overwrite existing files | — |

### `aranya-certgen signed <CA>`

Create a new certificate signed by an existing root CA with a P-256 ECDSA private key.

The CA path prefix is required to ensure the expected CA certificate is used for signing.

| Argument/Option | Description | Default |
|-----------------|-------------|---------|
| `<CA>` | Path prefix for CA files (loads {CA}.crt.pem and {CA}.key.pem) | required |
| `--cn <NAME>` | Common Name (CN) for the certificate. Used as the only subject alternative name (SAN) when no `--ip`/`--dns` is given; see below | required |
| `--ip <ADDR>` | IPv4 or IPv6 address SAN. Repeatable | — |
| `--dns <NAME>` | DNS name SAN (wildcards like `*.example.com` allowed). Repeatable | — |
| `-o, --output <PATH>` | Output path prefix (creates {output}.crt.pem and {output}.key.pem) | `cert` |
| `--days <DAYS>` | Validity period in days | `365` |
| `-p` | Create parent directories if they don't exist | — |
| `-f, --force` | Overwrite existing files | — |

### Choosing SANs for Aranya devices

Signed certificates include both the ServerAuth and ClientAuth extended key
usages, so one certificate serves as both the device's client and server
identity for Aranya's mTLS sync.

When a daemon syncs with a peer it uses the host part of the peer's address as
the TLS server name, and rustls checks it only against the certificate's SANs
(the CN is ignored). So **the certificate's SANs must include every IP address
or DNS name other devices use to reach this device**.

- With no `--ip` or `--dns`, the `--cn` value is the only SAN: an IP SAN if it
  parses as an IP address, otherwise a DNS SAN. For example, if peers call
  `add_sync_peer` with `10.0.0.5:4321`, use `--cn 10.0.0.5`.
- With any `--ip` or `--dns`, exactly those SANs are used and the CN is **not**
  added, so the CN can be a descriptive name. Repeat the flags to list every
  address the device is reachable at, e.g. LAN and VPN IPs plus a DNS name.

IP addresses must be given with `--ip`; `--dns 10.0.0.5` is rejected because
rustls never matches an IP address against a DNS SAN.
Other `--dns` values are only lightly checked, so double-check the `SANs:` line
in the output (a name with a port, like `host:4321`, will never match).

When `--ip`/`--dns` are given and the CN is not one of them, the tool prints a
warning as a reminder that peers cannot connect using the CN.

## Example Output

```
$ aranya-certgen ca --cn "My Company CA"
Generating root CA certificate...
  Certificate: ./ca.crt.pem

$ aranya-certgen signed ca --cn webserver
Generating certificate 'webserver'...
  Certificate: ./cert.crt.pem
  SANs: DNS:webserver

$ aranya-certgen signed ca --cn device1 --ip 10.0.0.5 --dns device1.local
Generating certificate 'device1'...
  Certificate: ./cert.crt.pem
  SANs: IP:10.0.0.5, DNS:device1.local
  Warning: CN 'device1' is not a SAN; peers cannot connect using it
```

## Renewing Certificates

To renew or reissue a device certificate, generate a new certificate using the same CA:

```bash
# Load existing CA and generate a new certificate
aranya-certgen signed ca --cn webserver --days 365 -f
```

The `-f` (force) flag overwrites the existing certificate files. The new certificate will:
- Have a new key pair (more secure than reusing keys)
- Have a fresh validity period starting from now
- Be signed by the same CA, so clients trusting the CA will accept the new certificate

**Note:** If you need to preserve the existing private key (not recommended), this tool does not currently support that workflow. You would need to use OpenSSL or similar tools to create a CSR with the existing key.

### Renewing the CA Certificate

CA certificates can also be renewed, but this requires all device certificates to be reissued since they reference the CA:

```bash
# Generate new CA (existing device certs stop validating once daemons are restarted with the new CA)
aranya-certgen ca --cn "My Company CA" --days 365 -f

# Reissue all device certificates
aranya-certgen signed ca --cn webserver --days 365 -f
aranya-certgen signed ca --cn device1 -o device1 --days 365 -f
# ... repeat for all devices
```

The daemon loads certificates only at startup. After replacing the CA or device
certificates, copy them into place on each device and restart its daemon.

To avoid an outage while rotating the CA, generate the new CA with a different
`-o` prefix instead of `-f`. Add the new CA certificate to every device's
`root_certs_dir` alongside the old one and restart. Then reissue and deploy the
device certificates, and finally remove the old CA certificate.

## Comparison with OpenSSL

This tool simplifies certificate generation compared to OpenSSL while guaranteeing use of expected P-256 ECDSA keys.

certgen:
```
aranya-certgen ca --cn "My Company CA" --days 365

aranya-certgen signed ca --cn webserver --days 365
```

openssl:
```
openssl req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout ca.key -nodes \
    -days 365 \
    -subj "/CN=My Company CA" \
    -out ca.pem

openssl req -x509 \
    -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -keyout server.key -nodes \
    -CA ca.pem -CAkey ca.key \
    -days 365 \
    -subj "/CN=webserver" \
    -addext "subjectAltName=DNS:webserver" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -out server.pem
```

The `-CA` option requires OpenSSL 3.0 or later. rustls ignores the CN, so the
`subjectAltName` extension is required (use `IP:<addr>` for an IP address; list
several comma-separated, e.g. `subjectAltName=IP:10.0.0.5,DNS:device1.local`).
