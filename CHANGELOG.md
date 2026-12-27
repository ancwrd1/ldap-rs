# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-27

### Added

- `escape_filter_value` function to escape untrusted values in search filters.
- Security policy (`SECURITY.md`) and this changelog.

### Changed

- The default rustls configuration explicitly uses the `aws-lc-rs` crypto provider.
- **Breaking:** requests on a terminated connection fail with `Error::ConnectionClosed`.
- Host names are resolved asynchronously instead of blocking the runtime thread. The connection timeout of
  10 seconds applies to each resolved address.
- The STARTTLS example no longer disables certificate verification.

### Fixed

- Responses could be lost if the server replied before the request was registered.
- Requests could hang after the server sent a notice of disconnection.
- `Pages` stream panicked when polled again after an error. It now ends.
- SASL GSSAPI bind selected integrity protection, which is not implemented, so the server could close the
  connection upon the next request. It now selects no security layer, and returns an error if the server
  requires one.
- Search filters with attribute names which contain hyphens, options (`userCertificate;binary`) or are
  specified as OID, with empty values, and with named matching rules (`cn:caseExactMatch:=`) were rejected.
- Only the first resolved address of the server was tried when connecting. All of them are tried now.
- Build with `tls-native-tls` as the only TLS backend, and build without any TLS backend.

### Security

- **Breaking:** `simple_bind` rejects an empty password with a non-empty username. Servers may report success for such
  requests without verifying the user. Anonymous bind with both values empty is still allowed.
- Message contents, including bind credentials, are no longer written to the `trace` log.
- Received messages are limited to 64 MiB, to prevent a server from exhausting the client memory.
- TLS handshake is limited to 30 seconds.

## [0.6.1] - 2026-11-05

### Changed

- The rustls backend verifies certificates with `rustls-platform-verifier` instead of `rustls-native-certs`.
- Updated `rasn` to 0.30 and `cross-krb5` to 0.5.

### Removed

- `parking_lot` and `once_cell` dependencies.

## [0.6.0] - 2026-01-17

### Changed

- **Breaking:** the default TLS backend is now rustls (`tls-rustls` feature) instead of native-tls.
- rustls is the default backend when both TLS features are enabled.
- rustls is used with its default features instead of the `ring` crypto provider.
- Updated `rasn` to 0.28.

## [0.5.2] - 2025-09-19

### Changed

- Switched to Rust 2024 edition.
- Updated `rasn` to 0.27.

## [0.5.1] - 2025-01-10

### Changed

- Updated the documentation. Documentation on docs.rs is built with both TLS backends.

## [0.5.0] - 2025-01-09

### Added

- `tls-native-tls` and `tls-rustls` features can be enabled together, with the backend selected at runtime.
- `TlsOptions::client_config` and `TlsOptions::tls_connector` to configure the TLS backends.

### Changed

- **Breaking:** `TlsOptions::default()` replaces `TlsOptions::plain()`.

### Removed

- **Breaking:** `ca_cert`, `identity`, `verify_hostname` and `verify_certs` methods of `TlsOptions`.
  Configure the TLS backend directly instead.

## [0.4.3] - 2024-04-20

### Changed

- Updated `rasn` to 0.14, `rustls` to 0.23 and `cross-krb5` to 0.4.

## [0.4.2] - 2023-12-23

### Changed

- Updated `rasn` to 0.12 and `rustls` to 0.22.

## [0.4.1] - 2023-05-01

### Changed

- Updated `rustls` to 0.21 and other dependencies.

## [0.4.0] - 2022-08-19

### Added

- Modify, add and delete operations.
- SASL GSSAPI (Kerberos) bind with the `gssapi` feature.
- Public `channel` module.

### Removed

- **Breaking:** `default-tls` feature. Use `tls-native-tls` instead.

## [0.3.1] - 2022-08-07

### Fixed

- Custom CA certificates with the rustls backend.

## [0.3.0] - 2022-08-07

### Added

- rustls backend with the `tls-rustls` feature.

### Changed

- **Breaking:** searches return `SearchEntry`, which includes the distinguished name, instead of `Attributes`.
- **Breaking:** the type of `oid::WHOAMI_OID` is now `&[u8]`.

## [0.2.0] - 2022-06-19

### Added

- `LdapClient::search_one` method.
- `oid` module.

## [0.1.2] - 2022-06-17

### Fixed

- Parsing of filters with escaped binary values.

## [0.1.1] - 2022-05-31

### Changed

- Corrected the crate keywords.

## [0.1.0] - 2022-05-31

### Added

- Initial release.

[Unreleased]: https://github.com/ancwrd1/ldap-rs/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/ancwrd1/ldap-rs/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/ancwrd1/ldap-rs/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/ancwrd1/ldap-rs/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/ancwrd1/ldap-rs/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/ancwrd1/ldap-rs/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/ancwrd1/ldap-rs/compare/0.4.3...v0.5.0
[0.4.3]: https://github.com/ancwrd1/ldap-rs/compare/0.4.2...0.4.3
[0.4.2]: https://github.com/ancwrd1/ldap-rs/compare/0.4.1...0.4.2
[0.4.1]: https://github.com/ancwrd1/ldap-rs/compare/0.4.0...0.4.1
[0.4.0]: https://github.com/ancwrd1/ldap-rs/compare/0.3.1...0.4.0
[0.3.1]: https://github.com/ancwrd1/ldap-rs/compare/0.3.0...0.3.1
[0.3.0]: https://github.com/ancwrd1/ldap-rs/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/ancwrd1/ldap-rs/compare/0.1.2...0.2.0
[0.1.2]: https://github.com/ancwrd1/ldap-rs/compare/0.1.1...0.1.2
[0.1.1]: https://github.com/ancwrd1/ldap-rs/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/ancwrd1/ldap-rs/releases/tag/0.1.0
