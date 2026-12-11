# pem-watch

A little offline lookout for certificate dates. Point it at PEM certificate
bundles to spot expired certificates, upcoming renewals, and certificates that
are not valid yet. No network calls, dependencies, or files changed. 🐾

## Build

Requires Go 1.23 or newer.

```sh
git clone https://github.com/hdhw/pem-watch.git
cd pem-watch
go build .
./pem-watch --help
```

Windows builds produce `pem-watch.exe`; run it with `./pem-watch.exe` in
PowerShell. You can also install the CLI with
`go install github.com/hdhw/pem-watch@latest` after the repository is published.

## Use

Put options before filenames. Quote paths that contain spaces.

```sh
# Default: warn about certificates expiring within 30 days.
./pem-watch certs/server.pem certs/chain.pem

# JSON for a build job; warn within the next 14 days.
./pem-watch --days 14 --json certs/server.pem

# Check only expired / not-yet-valid dates, with no advance renewal window.
./pem-watch --days 0 certs/server.pem

# A filename that starts with a dash.
./pem-watch -- -certificate.pem
```

Each certificate report includes its PEM block number, public subject,
`not_before`, `not_after`, remaining days, and status. Text output quotes paths
and subjects to escape unusual control characters. JSON includes `checked_at`,
`warning_days`, `ok`, and one result per input file. All files are checked even
when an earlier file fails.

| Status | Meaning |
| --- | --- |
| `valid` | Valid now and expires after the warning window |
| `expiring` | Valid now and expires within or exactly at the warning window |
| `expired` | Expiry is at or before the check time |
| `not-yet-valid` | Its validity period starts in the future |

The check uses one captured UTC time for the entire run. A day means 24 hours;
`days_remaining` can be fractional or negative. `--days` accepts integers from
0 through 36500 and defaults to 30.

| Exit code | Meaning |
| --- | --- |
| `0` | Every file contains certificates, all healthy |
| `1` | At least one certificate is expiring, expired, or not yet valid |
| `2` | Usage, read, PEM, or X.509 parsing error; takes priority over findings |

`--json` includes file errors in the report. Usage errors and help go to stderr.
Run the compiled binary when relying on these exact exit codes; `go run` wraps
the program and can translate its nonzero exit status.

## Input rules and limits

- Input is PEM, not raw DER or PKCS#12. Multiple `CERTIFICATE` blocks, LF/CRLF,
  whitespace between blocks, and an initial UTF-8 BOM are supported.
- Noncertificate PEM blocks are counted and ignored. Their encoded bytes and
  decoded contents never appear in reports. A file containing only a private
  key is an error because it contains no certificates.
- Framing is strict: malformed blocks, non-whitespace preambles/trailing text,
  and certificate PEM headers cause errors. Export plain PEM certificates if
  another tool adds human-readable descriptions such as `Bag Attributes`.
- Already parsed certificates remain in a report if a later block fails, but
  the file's error makes the whole run fail with code 2.
- Date checks do not verify chain trust, signatures, hostnames, revocation,
  intended usage, or the certificate used by a running service. This tool only
  inspects the local files you name; symlinked inputs are read normally.
- Input bundles are read into memory. No certificate or private-key material is
  uploaded. Reports contain public certificate subjects and local paths, which
  you may still want to review before sharing.

## Develop

```sh
gofmt -w .
go test ./...
go vet ./...
```

Tests generate throwaway Ed25519 certificates locally; no network or credentials
are needed. They cover threshold boundaries, future validity, multiple inputs,
CRLF bundles, malformed PEM, and keeping private content out of errors. CI checks
Go 1.23 and the current stable release on Linux and Windows.

MIT licensed, © 2026 bymire.
