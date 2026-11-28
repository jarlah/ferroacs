# Security Policy

## Supported Versions

ferroacs is currently approaching its initial public `0.x` release. Security fixes are applied to
the `master` branch and the latest minor release.

| Version | Supported |
|---------|-----------|
| `master` / latest release | Yes |
| Older snapshots | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues or pull requests.**

Instead, please report them privately using **GitHub Private Vulnerability Reporting**
(*Security* → *Advisories* → *Report a vulnerability* in this repository).

Please include as much of the following as you can:

- Affected component (CWMP endpoint, USP WebSocket/MQTT MTP, REST API, UI auth, STUN, syslog, upload/file endpoints, etc.)
- Steps to reproduce, minimal payload/request, or proof of concept
- Potential impact and any suggested remediation

### What to Expect

- **Acknowledgement:** within 3 business days.
- **Triage & assessment:** within 7 business days, including severity assessment and planned fix timeline.
- **Coordinated disclosure:** we will work with you on a fix and advisory before publishing details.

## Security Scope

Examples of issues in scope:

- Authentication or authorization bypasses in CWMP (Basic/Digest), REST API (Bearer/Basic/Cookie),
  Web UI server functions, `/files`, `/uploads`, or `/metrics`
- Scope/RBAC escalation across unit types or profiles
- Denial of service via malformed SOAP/XML envelopes, deeply nested XML, oversized uploads, or
  crafted USP protobuf / `SessionContext` SAR payloads
- SQL injection, XSS in the Leptos UI, or credential leakage in logs / conversation logs
- TLS/mTLS validation flaws in MQTT or outbound HTTP connection requests / webhooks

## Production Hardening Checklist

Before exposing ferroacs to a production CPE network:

1. **Always use TLS** for `/cwmp`, `/usp`, `/files`, `/uploads`, `/api/v1`, and the Web UI. Either
   configure `[tls]` (ferroacs serves HTTPS itself, optionally with mTLS via `client_ca`), or
   terminate TLS at a reverse proxy and set `behind_tls_proxy = true`. With neither, the server logs
   an `INSECURE` warning at startup: credentials, tokens and device data then travel in plain text,
   and running that way is at your own risk.
2. **Generate a strong `secret_key`** (`openssl rand -hex 32`) shared across all cluster nodes; never
   use example keys from `config/docker.toml` or `config/dev.toml`.
3. **Change the bootstrap admin password** (`FERROACS_ADMIN_PASSWORD`) and prefer scoped API tokens
   for automation.
4. **Enable CWMP authentication** (`auth = "digest"` or per-device secrets) and `file_auth = true`
   for firmware/config downloads and uploads.
5. **Enable MQTT TLS/mTLS** (`[usp.mqtt.tls]`) when connecting to an external broker.
6. **Protect `/metrics`** by setting `metrics_token` or restricting access at the reverse proxy.
7. **Restrict network access** to PostgreSQL, STUN (UDP 3478), and Syslog (UDP 514) to your
   management/CPE network segments.
8. **Use `registration = "known_unit_types"` or `"off"`** in production rather than open `discovery`
   unless onboarding on a trusted/isolated provisioning VLAN.
