# Security Policy

## Supported Versions

Security fixes are released for the latest minor version only.

| Version | Supported |
| ------- | --------- |
| 0.7.x   | Yes       |
| < 0.7   | No        |

## Reporting a Vulnerability

Please do not report security issues in public GitHub issues or pull requests.

Send a report to <dmitry@pankratov.net> with `ldap-rs security` in the subject, including:

* the affected version and enabled feature flags;
* a description of the issue and its impact;
* steps or code to reproduce it, if available.

Please allow time for a fix to be released before disclosing the issue publicly.
Fixed vulnerabilities will be described in the release notes, and reporters will be credited
unless they prefer otherwise.

## Using the Library Securely

* **Use TLS.** Connections are unencrypted by default, and a simple bind then sends the password
  in clear text. Use `TlsOptions::tls()` (usually with port 636) or `TlsOptions::start_tls()`.
* **Keep certificate verification enabled.** Do not use `danger_accept_invalid_certs` or a custom
  verifier that accepts any certificate outside of testing. For a private CA, add its certificate
  to the trust store instead.
* **Reject empty credentials.** Many LDAP servers treat a simple bind with a user name and an empty
  password as a successful *unauthenticated* bind (RFC 4513, section 5.1.2). Versions 0.7.0 and
  later reject it; with earlier versions check the password first. An empty user name with an empty
  password is an anonymous bind and is allowed, so check for it if you verify user credentials.
* **Escape untrusted input.** Values inserted into search filters or distinguished names are not
  escaped automatically. Use `escape_filter_value` (added in 0.7.0) for filter values. For
  distinguished names, follow RFC 4514.
* **Do not enable `trace` logging with version 0.6.1 or earlier.** At this level they log complete
  LDAP messages, including bind credentials. Later versions log only message metadata.
* **Set timeouts.** Only connecting has built-in timeouts, and versions up to 0.6.1 do not limit the
  TLS handshake. Wrap other operations in `tokio::time::timeout`.
* **Use Kerberos only over TLS.** The `gssapi` feature does not implement SASL message protection
  or channel binding.
