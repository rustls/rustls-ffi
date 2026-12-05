# Changelog

## 0.15.8 (2026-12-05)

This release updates `rustls` to 0.23.49.

### Changes

The `prefer-post-quantum` Cargo feature remains enabled by default for compatibility. Its
only effect is to enable `aws-lc-rs`. The `aws-lc-rs` provider now prefers `X25519MLKEM768`
key exchange even when built without the `prefer-post-quantum` feature.

With the default `aws-lc-rs` provider, TLS 1.3 clients now send initial key shares for
`X25519MLKEM768` and P-384. TLS 1.3 servers now prioritize mutually supported
post-quantum groups, followed by stronger classical groups.

### Deprecations

The `ring` cryptography provider is deprecated because it lacks post-quantum support.
`rustls_ring_crypto_provider()` now produces a provider-specific deprecation warning.
Builds that select `ring` through Cargo features alone do not receive that warning.

The process-default provider APIs are deprecated. Construct the provider your application
uses, retain its handle, and pass it to each operation that needs cryptography.

| Deprecated API | Replacement |
| --- | --- |
| `rustls_client_config_builder_new()` | `rustls_client_config_builder_new_custom()` |
| `rustls_server_config_builder_new()` | `rustls_server_config_builder_new_custom()` |
| `rustls_web_pki_client_cert_verifier_builder_new()` | `rustls_web_pki_client_cert_verifier_builder_new_with_provider()` |
| `rustls_web_pki_server_cert_verifier_builder_new()` | `rustls_web_pki_server_cert_verifier_builder_new_with_provider()` |
| `rustls_crypto_provider_default()` | Construct and retain an explicit provider, e.g. with `rustls_aws_lc_rs_crypto_provider()` |
| `rustls_crypto_provider_builder_build_as_default()` | `rustls_crypto_provider_builder_build()` |
| `rustls_crypto_provider_builder_new_from_default()` | `rustls_crypto_provider_builder_new_with_base()` |
| `rustls_default_crypto_provider_ciphersuites_len()` | `rustls_crypto_provider_ciphersuites_len()` |
| `rustls_default_crypto_provider_ciphersuites_get()` | `rustls_crypto_provider_ciphersuites_get()` |
| `rustls_default_crypto_provider_random()` | `rustls_crypto_provider_random()` |
| `rustls_platform_server_cert_verifier()` | `rustls_platform_server_cert_verifier_try_with_provider()` |
| `rustls_certified_key_build()` | `rustls_crypto_provider_load_key()` followed by `rustls_certified_key_build_with_signing_key()` |

## 0.15.7 (2026-10-26)

This is a minor release, fixing one security issue and improving API
documentation.

### Security

This update addresses
[GHSA-rc3f-4j82-cmrg](https://github.com/rustls/rustls-ffi/security/advisories/GHSA-rc3f-4j82-cmrg),
a security issue affecting `rustls_client_connection_new()` and
`rustls_client_connection_new_alpn()`. These functions retained a reference to
the caller's `server_name` buffer after returning, rather than copying it. The
API documentation did not require the buffer to outlive the call and as a result
if the caller freed or reused the buffer, later TLS processing read freed
memory.

Clients that free or reuse the `server_name` buffer after the constructor
returns are affected. This is most likely for language bindings that pass
temporary strings. Callers that keep the `server_name` buffer alive for the
lifetime of the `rustls_client_config` are not affected.

Versions 0.12.0 through 0.15.6 are affected. Version 0.15.7+ changed these APIs
to copy the input buffer. Additionally our FFI helpers have been updated to
prevent this class of issue in the future, and documentation throughout has been
improved to clarify lifetime/ownership of inputs/returns.

## 0.15.6 (2026-10-20)

This is a minor release, notably updating `rustls-webpki` so it includes
countermeasures for CVE-2026-111943.

## 0.15.5 (2026-10-14)

This is a minor release updating `rustls` to
[0.23.46](https://github.com/rustls/rustls/releases/tag/v%2F0.23.46).

### Security

This update addresses
[GHSA-h2v8-394m-p7vv](https://github.com/rustls/rustls/security/advisories/GHSA-h2v8-394m-p7vv),
a security issue allowing a peer to exhaust memory with a malicious Brotli
compressed certificate before authentication. This only affects builds with
the `cert_compression` feature enabled (disabled by default). Clients connecting
to a malicious server and servers requesting client certificates are affected
and the attacker does not need a trusted certificate.

This update addresses
[GHSA-w44r-93j7-qv28](https://github.com/rustls/rustls/security/advisories/GHSA-w44r-93j7-qv28),
a security issue allowing an unauthenticated server response to influence the
key exchange used by later connections sharing a `rustls_client_config` and
server name. Clients preferring post-quantum key exchange could subsequently
negotiate classical X25519 if the server accepts that key share instead of
requesting a hybrid one. This removes post-quantum protection for those
connections without bypassing authentication.

This update addresses
[GHSA-vp88-798v-h67f](https://github.com/rustls/rustls/security/advisories/GHSA-vp88-798v-h67f),
a security issue affecting clients that enable Encrypted Client Hello with
`rustls_client_config_builder_enable_ech()` and buffer application data with
`rustls_connection_write()` before the handshake completes. If the server
rejects ECH, that data could be sent to the authenticated outer server before
the fatal alert, despite the handshake reporting failure. ECH GREASE is not
affected.

This update also addresses
[GHSA-c8m5-c952-6cm4](https://github.com/rustls/rustls/security/advisories/GHSA-c8m5-c952-6cm4),
which could expose session secrets when a custom client session store uses
Rust's `Debug` formatting. This does not affect rustls-ffi users: the C API
uses the built-in cache and does not expose these formatters.

## 0.15.4 (2026-09-25)

This is a minor release with one security fix. It also updates `rustls` to
[0.23.45](https://github.com/rustls/rustls/releases/tag/v%2F0.23.45).

### Security

This update addresses
[GHSA-2mjx-qc3c-rqvc](https://github.com/rustls/rustls/security/advisories/GHSA-2mjx-qc3c-rqvc),
a security issue affecting TLS 1.3 handshake message processing that could allow
a broken peer to send plaintext handshake messages where an encrypted one is
expected without rustls rejecting the connection.

### Added

* ML-DSA certificate signature support when using the `aws-lc-rs` cryptography
  provider, inherited from the upstream `rustls`
  [0.23.44 release](https://github.com/rustls/rustls/releases/tag/v%2F0.23.44).
  This includes ML-DSA-44, ML-DSA-65, and ML-DSA-87, and is independent of the
  `prefer-post-quantum` feature that controls `X25519MLKEM768` key-exchange
  priority.

## 0.15.3 (2026-04-22)

This is a minor release with one security fix. It also updates `rustls` to
[0.23.39](https://github.com/rustls/rustls/releases/tag/v%2F0.23.39).

### Security

This update addresses
[RUSTSEC-2026-0104](https://rustsec.org/advisories/RUSTSEC-2026-0104.html);
a security issue affecting CRL parsing that could result in a panic prior
to the validation of a CRL's signature.

This security issue only affects users of the
`rustls_web_pki_client_cert_verifier_builder_add_crl()` and
`rustls_web_pki_server_cert_verifier_builder_add_crl()` APIs.

## 0.15.2 (2026-04-15)

This is a minor release with two security fixes. It also updates `rustls` to
[0.23.38](https://github.com/rustls/rustls/releases/tag/v%2F0.23.38).

### Security

This update addresses
[RUSTSEC-2026-0098](https://rustsec.org/advisories/RUSTSEC-2026-0098.html) and 
[RUSTSEC-2026-0099](https://rustsec.org/advisories/RUSTSEC-2026-0099.html);
two security issues affecting name constraint checking with the webpki
certificate verifiers. Both issues are reachable only after signature
verification and require misissuance to exploit.

These low-impact vulnerabilities only affect users of the
`rustls_web_pki_[server|client]_cert_verifier_builder` APIs.

### Added

* `rustls_client_config_builder_set_check_selected_alpn()`
  * Allows configuring a to-be-built client config to allow skipping a check
    that the server's selected ALPN was in the list offered by the client. This
    defaults to true, matching the behavior before the option to skip the check
    was available.

## 0.15.1 (2026-03-13)

This is a minor release with one security fix. It updates `rustls` to
[0.23.37](https://github.com/rustls/rustls/releases/tag/v%2F0.23.37).

### Security

Updates `rustls-webpki` to
[0.103.10](https://github.com/rustls/webpki/releases/tag/v%2F0.103.10):

This update addresses
[RUSTSEC-2026-0049](https://rustsec.org/advisories/RUSTSEC-2026-0049.html);
a security issue affecting CRL revocation checking.

This low-impact vulnerability affects users of the
`rustls_web_pki_[server|client]_cert_verifier_builder` APIs that populated CRLs
with `rustls_web_pki_server_cert_verifier_builder_add_crl()`. If a certificate
signed by a trusted certificate authority contained multiple CRL distribution
points, only the first was checked against the CRL's issuing distribution point.

In a default configuration this oversight meant that revocation checking would
fail-closed with an incorrect, but safe, `RUSTLS_RESULT_CERT_UNKNOWN_ISSUER`
error.

If configured with
`rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status()`, then
revocation checking would fail-open, potentially allowing use of certificate
revoked by the CRL.

Inducing this bug requires a trusted certificate issuer to be compromised, which
can result in more serious revocation bypasses and security issues.

### Added

* version detection macros in the C header
  (https://github.com/rustls/rustls-ffi/pull/576): 
  * `RUSTLS_VERSION_MAJOR`, `RUSTLS_VERSION_MINOR`, `RUSTLS_VERSION_PATCH`
    individual version components as integers.
  * `RUSTLS_VERSION_NUMBER` - a single number encoding the version as
    `(major << 16 | minor << 8 | patch)`.

* additional error variants (https://github.com/rustls/rustls-ffi/pull/574):
  * `RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_SIGNATURE_ALGORITHM` - for
    CRL signature algorithm errors.
  * `RUSTLS_RESULT_CERT_UNSUPPORTED_SIGNATURE_ALGORITHM` - for certificate
    signature algorithm errors.

* `rustls_platform_server_cert_verifier_try_with_provider()`
  (https://github.com/rustls/rustls-ffi/pull/574):
  * A safer alternative to `rustls_platform_server_cert_verifier_with_provider`
    with better error reporting. The older function for constructing a server
    cert verifier backed by the platform verifier is now deprecated.

* `rustls_connection_get_tls13_tickets_received()`
  (https://github.com/rustls/rustls-ffi/pull/574):
  * Returns the number of TLS 1.3 tickets received by a client connection. This
    is FFI for the Rustls `ClientConnection::tls13_tickets_received()` API.

* `rustls_client_connection_new_alpn()`
  (https://github.com/rustls/rustls-ffi/pull/566):
  * constructs a client `rustls_connection` with custom ALPN protocol support
    that differs from the base `rustls_client_config`.

### Deprecated

* Deprecated functions are now visually annotated on the [documentation
  website](https://ffi.rustls.dev).
  (https://github.com/rustls/rustls-ffi/pull/584) and in the header file using
  the appropriate clang/GCC/MSVC attributes
  (https://github.com/rustls/rustls-ffi/pull/579).

* Platform server cert verifier creation is now fallible, returning
  a `rustls_result` that must be handled appropriately.

  The pre-existing `rustls_platform_server_cert_verifier_with_provider()` is
  now deprecated in favor of
  `rustls_platform_server_cert_verifier_try_with_provider()`.

### Changed

* Post-quantum key exchange (`X25519MLKEM768`) is now preferred by default
  matching upstream rustls (https://github.com/rustls/rustls-ffi/pull/566)

* An additional field is now exposed in `rustls_client_hello`
  (https://github.com/rustls/rustls-ffi/pull/574):
  * `named_groups` - the supported key exchange groups advertised by the client.
  * This is a breaking change, but limited to the server-side
    `rustls_server_config_builder_set_hello_callback` APIs that are documented
    as **experimental**.

## 0.15.0 (2025-03-25)

This release updates to [Rustls 0.23.25][] and increases the project minimum
supported rust version (MSRV) from 1.71 to 1.74 to avoid a Rust compiler bug
provoked by the ECH support in Rustls.

[Rustls 0.23.25]: https://github.com/rustls/rustls/releases/tag/v%2F0.23.25

### Added

* Binary releases:
  * Starting with the 0.15.0 release we now publish pre-built `.zip`s for:
    Windows (`x86_64` MSVC), Linux (`x86_64` GNU libc), and Apple (`ARM64` and
    `x86_64`) and a `.deb` for Debian/Ubuntu `x86_64`. These can be used to
    build software using `rustls-ffi` without needing `cargo`/`cargo-c`/`rustc`.

* API documentation is now available online at https://ffi.rustls.dev

* Post-quantum key exchange with `X25519MLKEM768`.
  * Enabled by default at a low priority. See the `prefer-post-quantum` feature
    flag to change this behavior.

* New opt-in feature flags:
  * Optional support for making the post-quantum key exchange `X25519MLKEM768`
    the most-preferred key exchange by enabling the `prefer-post-quantum`
    feature flag. Requires the `aws-lc-rs` crypto provider.
  * Optional support for [RFC 8879][] certificate compression by enabling the
    `cert_compression` feature when building `rustls-ffi`. When enabled
    connections will transparently use certificate compression with Brotli or
    ZLib based on peer compatibility.
  * Optional FIPS-140-3 support using the `aws-lc-rs` provider. Enabled with the
    `fips` feature when building `rustls-ffi`. When enabled the `aws-lc-rs`
    crypto provider is used in its FIPS compatible mode. See the [Rustls
    project documentation][FIPS-docs] for more information on FIPS status.

* Encrypted Client Hello (ECH) support for client connections.
  * `rustls_hpke` struct for representing supported HPKE suites.
  * `rustls_supported_hpke()` function for returning a const pointer to
    a `rustls_hpke` instance if available. Only the `aws-lc-rs` backend returns
    a non-`NULL` value at this time.
  * `rustls_client_config_builder_enable_ech_grease()` client config
    builder function for configuring ECH GREASE using a `rustls_hpke`. This
    chooses a supported HPKE suite at random and is an anti-ossification
    measure clients may opt-in to when not performing "real" ECH.
  * `rustls_client_config_builder_enable_ech()` client config builder function
    for configuring ECH using a `rustls_hpke` and a TLS encoded ECH config list.
    The encoded ECH config list should be retrieved from DNS using a secure
    transport, such as DNS-over-HTTPS. See the `librustls/tests/client.c`
    example, and the `ech-fetch.rs` tool, for example usage.

* Additional connection information APIs:
  * Negotiated key exchange group, using
    `rustls_connection_get_negotiated_key_exchange_group()` for the IANA
    registered identifier, and
    `rustls_connection_get_negotiated_key_exchange_group_name()` for the name as
    a `rustls_str`.
  * Determining whether the handshake was a full TLS handshake, a full TLS
    handshake with an extra hello retry request (HRR) round-trip, a resumed TLS
    or a handshake, using `rustls_connection_handshake_kind()`. This returns
    a `rustls_handshake_kind` enum variant, which can be translated to
    a `rustls_str` using `rustls_handshake_kind_str()`.

* Support for checking whether a `rustls_certified_key`'s certificate matches
  the corresponding private key using `rustls_certified_key_keys_match()`.

* Support for queuing TLS 1.3 key updates using
  `rustls_connection_refresh_traffic_keys()`.

* Support for strict handling of CRL expiry using
  `rustls_web_pki_server_cert_verifier_enforce_revocation_expiry()` to customize
  a `rustls_web_pki_server_cert_verifier_builder` builder instance to reject
  CRLs with a next update in the past.

* Support for building `rustls-ffi` without any built in cryptography providers.
  This is mainly helpful for users that don't intend to use `aws-lc-rs` or
  `*ring*` but instead will bring their own FFI-ready `rustls_crypto_provider`.

* SSLKEYLOG support:
  * For simple logging to a file, use
    `rustls_server_config_builder_set_key_log_file()` or
    `rustls_client_config_builder_set_key_log_file()` with a client/server
    config builder to have the `SSLKEYLOGFILE` env var used to log an NSS
    formatted key log file appropriate for use with Wireshark and other tools.
  * For deeper integration, use `rustls_server_config_builder_set_key_log()` or
    `rustls_client_config_builder_set_key_log()` to configure C callbacks to be
    invoked to decide which secrets are logged and to do the logging.
  * See `librustls/tests/client.c` and `librustls/tests/server.c` for example
    usage.

* FIPS-140-3 APIs:
  * `rustls_default_fips_provider()` for instantiating a FIPS compatible
    `rustls_crypto_provider` (requires "fips" feature enabled).
  * `rustls_crypto_provider_fips()` for determining if a `rustls_crypto_provider`
    is FIPS compatible or not.
  * `rustls_client_config_fips()` for determining if a `rustls_client_config`
    was built with a FIPS compatible `rustls_crypto_provider`.
  * `rustls_server_config_fips()` for determining if a `rustls_server_config`
    was built with a FIPS compatible `rustls_crypto_provider`.
  * `rustls_connection_fips()` for determining if a `rustls_connection` was
    created from a `rustls_client_config` or `rustls_server_config` that was
    built with a FIPS compatible `rustls_crypto_provider`.

* Additional `rustls_result` error variants:
  * `RUSTLS_RESULT_CERT_EXPIRED_REVOCATION_LIST`,
    `RUSTLS_RESULT_MESSAGE_CERTIFICATE_PAYLOAD_TOO_LARGE`,
    `RUSTLS_RESULT_INCONSISTENT_KEYS_KEYS_MISMATCH`,
    `RUSTLS_RESULT_INCONSISTENT_KEYS_UNKNOWN`,
    `RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_INVALID_CONFIG_LIST`,
    `RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_NO_COMPATIBLE_CONFIG`,
    `RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_SNI_REQUIRED`.

[RFC 8879]: https://www.rfc-editor.org/rfc/rfc8879
[FIPS-docs]: https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html

### Changed

* Calling `rustls_server_config_builder_build()` with no certificate/key
  configured previously returned `RUSTLS_RESULT_GENERAL`, it now returns
  `RUSTLS_RESULT_NO_CERT_RESOLVER`.

* The `rustls_server_connection_get_server_name()` function now returns
  a `rustls_str` instead of writing to a user provided buffer with out
  parameters.

* The `rustls_server_config_builder_set_persistence()` function is now `void`
  instead of returning a `rustls_error`.

* [cargo-c][] is now the only supported method for building `rustls-ffi`. It
  supports building both static and shared libraries as well as making `.pc`
  pkg-config files per-platform. The pre-existing GNU `Makefile` has been
  removed in favour of `cargo-c`. See our README for more information.

* Building the client/server **examples** now requires `cmake`. The GNU Makefile
  has been removed in favour of unifying the example build system with `cmake`.
  Users only interested in building `rustls-ffi` (not the example applications)
  do not require `cmake` unless it is a requirement of their chosen cryptography
  provider (e.g. `aws-lc-rs` in fips mode).

[cargo-c]: https://github.com/lu-zero/cargo-c

### Removed

* N/A


## 0.14.1 (2024-11-22)

This release updates to [Rustls 0.23.18][] and increases the project MSRV from
1.64 to 1.71, matching the upstream Rustls MSRV.

Notably this brings in a fix for an availability issue for **servers** using
the `rustls_acceptor` type and associated APIs. See the upstream 0.23.18
release notes for more information.

[Rustls 0.23.18]: https://github.com/rustls/rustls/releases/tag/v%2F0.23.18

## 0.14.0 (2024-09-12)

This release updates to [Rustls 0.23.13][] and changes the rustls-ffi API to allow
choosing a cryptography provider to use with Rustls.

The default provider has been changed to match the Rustls default,
[`aws-lc-rs`][]. Users that wish to continue using `*ring*` as the provider may
opt-in. See the `README` for more detail on supported platforms and build
requirements.

[Rustls 0.23.13]: https://github.com/rustls/rustls/releases/tag/v%2F0.23.13
[`aws-lc-rs`]: https://github.com/aws/aws-lc-rs

### Added

* A new `rustls_crypto_provider` type has been added to represent
  `rustls::CryptoProvider` instances.
  * The current process-wide default crypto provider (if any) can be retrieved
    with `rustls_crypto_provider_default()`.
  * If rustls-ffi was built with `aws-lc-rs`, (`DEFINE_AWS_LC_RS` is true), then
    `rustls_aws_lc_rs_crypto_provider()` can be used to retrieve the `aws-lc-rs`
    provider.
  * If rustls-ffi was built with `ring`, (`DEFINE_RING` is true), then
    `rustls_ring_crypto_provider()` can be used to retrieve the `aws-lc-rs`
    provider.
  * Ciphersuites supported by a specific `rustls_crypto_provider` can be retrieved with
    `rustls_crypto_provider_ciphersuites_len()` and `rustls_crypto_provider_ciphersuites_get()`.
  * Ciphersuites supported by the current process-wide default crypto provider (if any) can
    be retrieved with `rustls_default_crypto_provider_ciphersuites_len()` and
    `rustls_default_crypto_provider_ciphersuites_get()`.
  * A buffer can be filled with cryptographically secure random data from
    a specific `rustls_crypto_provider` using `rustls_crypto_provider_random()`,
    or the process-wide default provider using `rustls_default_crypto_provider_random()`.

* A new `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER` `rustls_result` was added to
  indicate when an operation that requires a process-wide default crypto
  provider fails because no provider has been installed as the default, or
  the default was not implicit based on supported provider.

* A new `rustls_crypto_provider_builder` type has been added to customize, or
  install, a crypto provider.
   * `rustls_crypto_provider_builder_new_from_default` will construct a builder
     based on the current process-wide default.
   * `rustls_crypto_provider_builder_new_with_base` will construct a builder
     based on a specified `rustls_crypto_provider`.
   * Customization of supported ciphersuites can be achieved with
     `rustls_crypto_provider_builder_set_cipher_suites()`.
   * The default process-wide provider can be installed from a builder using
     `rustls_crypto_provider_builder_build_as_default()`, if it has not already
     been done.
   * Or, a new `rustls_crypto_provider` instance built with
     `rustls_crypto_provider_builder_build()`.
   * See the function documentation for more information on recommended
     workflows.

* A new `rustls_signing_key` type has been added to represent a private key
  that has been parsed by a `rustls_crypto_provider` and is ready to use for
  cryptographic operations.
   * Use `rustls_crypto_provider_load_key()` to load a `signing_key` from
     a buffer of PEM data using a `rustls_crypto_provider`.
   * Use `rustls_certified_key_build_with_signing_key()` to build
     a `rustls_certified_key` with a PEM cert chain and a `rustls_signing_key`.

* New `rustls_web_pki_client_cert_verifier_builder_new_with_provider()` and
  `rustls_web_pki_server_cert_verifier_builder_new_with_provider()`
  functions have been added to construct `rustls_client_cert_verifier` or
  `rustls_server_cert_verifier` instances that use a specified
  `rustls_crypto_provider`.

* Support for constructing a `rustls_server_cert_verifier` that uses the
  platform operating system's native certificate verification functionality was
  added. See the [`rustls-platform-verifier`] crate docs for
  more information on supported platforms.
    * Use `rustls_platform_server_cert_verifier()` to construct a platform verifier
      that uses the default crypto provider.
    * Use `rustls_platform_server_cert_verifier_with_provider()` to construct a
      platform verifier that uses the specified `rustls_crypto_provider`.
    * The returned `rustls_server_cert_verifier` can be used with
      a `rustls_client_config_builder` with
      `rustls_client_config_builder_set_server_verifier()`.

* A new `rustls_supported_ciphersuite_protocol_version()` function was added for
  getting the `rustls_tls_version` IANA registered protocol version identifier
  supported by a given `rustls_supported_ciphersuite`.

* When using `aws-lc-rs` as the crypto provider, NIST P-521 signatures are now
  supported.

[`rustls-platform-verifier`]: https://github.com/rustls/rustls-platform-verifier

### Changed

* `rustls_server_config_builder_new()`, `rustls_client_config_builder_new()`,
  `rustls_web_pki_client_cert_verifier_builder_new()`, and
  `rustls_web_pki_server_cert_verifier_builder_new()`, and
  `rustls_certified_key_build` functions now use the process
  default crypto provider instead of being hardcoded to use `ring`.

* `rustls_server_config_builder_new_custom()` and
  `rustls_client_config_builder_new_custom()` no longer take custom
  ciphersuites as an argument. Instead they require providing
  a `rustls_crypto_provider`.
    * Customizing ciphersuite support is now done at the provider level using
      `rustls_crypto_provider_builder` and
      `rustls_crypto_provider_builder_set_cipher_suites()`.

* `rustls_server_config_builder_build()` and
  `rustls_client_config_builder_build()` now use out-parameters for the
  `rustls_server_config` or `rustls_client_config`, and return a `rustls_result`.
  This allows returning an error if the build operation fails because a suitable
  crypto provider was not available.

* `rustls_client_config_builder_build()` now returns
  a `RUSTLS_RESULT_NO_SERVER_CERT_VERIFIER` `rustls_result` error if a server
  certificate verifier was not set instead of falling back to a verifier that
  would fail all certificate validation attempts.

* The `NoneVerifier` used if a `rustls_client_config` is constructed by
  a `rustls_client_config_builder` without a verifier configured has been
  changed to return an unknown issuer error instead of a bad signature error
  when asked to verify a server certificate.

* Error specificity for revoked certificates was improved.

### Removed

* The `ALL_CIPHER_SUITES` and `DEFAULT_CIPHER_SUITES` constants and associated
  functions (`rustls_all_ciphersuites_len()`,
  `rustls_all_ciphersuites_get_entry()`, `rustls_default_ciphersuites_len()` and
  `rustls_default_ciphersuites_get_entry()`) have been
  removed. Ciphersuite support is dictated by the `rustls_crypto_provider`.
  * Use `rustls_default_supported_ciphersuites()` to retrieve
    a `rustls_supported_ciphersuites` for the default `rustls_crypto_provider`.
  * Use `rustls_crypto_provider_ciphersuites()` to retrieve a
   `rustls_supported_ciphersuites` for a given `rustls_crypto_provider`.
  * Use `rustls_supported_ciphersuites_len()` and
    `rustls_supported_ciphersuites_get()` to iterate the
    `rustls_supported_ciphersuites`.

## 0.13.0 (2024-03-28)

This release updates to [Rustls 0.23.4] and continues to use `*ring*` as the
only cryptographic provider.

[Rustls 0.23.4]: https://github.com/rustls/rustls/releases/tag/v%2F0.23.4

### Added

* A new `rustls_accepted_alert` type is added. Calling
  `rustls_accepted_alert_bytes` on this type produces TLS data to write
  in the case where a server acceptor encountered an error accepting a client.
  The returned TLS data should be written to the connection before freeing
  the `rustls_accepted_alert` by calling `rustls_accepted_alert_write_tls` with
  a `rustls_write_callback` implementation.

### Changed

* The `rustls_acceptor_accept` and `rustls_accepted_into_connection` API
  functions now require an extra `rustls_accepted_alert` out parameter. This
  parameter will only be set when an error occurs accepting a client connection
  and can be used to write any generated alerts to the connection to signal
  the accept error to the peer.

* The experimental cargo-c build support has been updated to use a vendored
  header file. This avoids the need for nightly rust or `cbindgen` when using
  this build method.

## 0.12.2 (2024-03-28)

### Changed

* The experimental cargo-c build support has been updated to use a vendored
  header file. This avoids the need for nightly rust or `cbindgen` when using
  this build method.

## 0.12.1 (2024-03-21)

### Added

* Initial support for building with [cargo-c].
* Experimental support for building `rustls-ffi` as a dynamic library (`cdylib`).

[cargo-c]: https://github.com/lu-zero/cargo-c

## 0.12.0 (2023-12-03)

This release updates to [Rustls 0.22], but does not yet expose support for
customizing the cryptographic provider. This will be added in a future release,
and 0.12.0 continues to use `*ring*` as the only cryptographic provider.

[Rustls 0.22]: https://github.com/rustls/rustls/releases/tag/v%2F0.22.0

### Added

* `RUSTLS_RESULT_CLIENT_CERT_VERIFIER_BUILDER_NO_ROOT_ANCHORS` error code,
  returned when a client cert verifier is being built that hasn't provided any
  root trust anchors.
* The server certificate verifier now supports CRL revocation checking through
  policy and CRLs provided to the server certificate verifier builder.
* Client certificate verifier builder now supports controlling CRL revocation
  status check depth and unknown revocation policy.

### Changed

* The root certificate store constructor (`rustls_root_cert_store_new`) and the
  function to add PEM content (`rustls_root_cert_store_add_pem`) have been
  replaced with a new `rustls_root_cert_store_builder` type, constructed with
  `rustls_root_cert_store_builder_new`. PEM content can be added with
  `rustls_root_cert_store_builder_add_pem` and
  `rustls_root_cert_store_builder_load_roots_from_file`.
* The client verifier builders (
  `rustls_allow_any_anonymous_or_authenticated_client_builder`, and
  `rustls_allow_any_authenticated_client_builder`) as well as the client
  verifier types (`rustls_allow_any_anonymous_or_authenticated_client_verifier`,
  `rustls_allow_any_authenticated_client_verifier`) have been replaced with
  `rustls_web_pki_client_cert_verifier_builder` and `rustls_client_cert_verifier`.
* The server config client verifier setters
  (`rustls_server_config_builder_set_client_verifier` and
  `rustls_server_config_builder_set_client_verifier_optional`) have been
  replaced with `rustls_server_config_builder_set_client_verifier`.
* The client config builder functions for specifying root trust anchors
  (`rustls_client_config_builder_use_roots` and
  `rustls_client_config_builder_load_roots_from_file`) have been replaced
  with a server certificate verifier builder
  (`rustls_web_pki_server_cert_verifier_builder`) constructed with
  `rustls_web_pki_server_cert_verifier_builder_new` and
  a `rustls_root_cert_store`. The built `rustls_web_pki_server_cert_verifier`
  can be provided to a client config builder with
  `rustls_client_config_builder_set_server_verifier`.
* CRL validation defaults to checking the full certificate chain, and treating
  unknown revocation status as an error condition.

### Removed

* `RUSTLS_RESULT_CERT_SCT_*` error codes have been removed.

## 0.11.0 (2023-07-14)

### Added

- Added support for providing certificate revocation lists (CRLs) to client
  certificate verifiers via the new builder types. (#324).
- Some new certificate revocation list related error codes starting with
  RUSTLS_RESULT_CERT_REVOCATION_LIST. (#324).

### Changed

- rustls_client_cert_verifier became
  rustls_allow_any_authenticated_client_verifier and must be constructed from a
  rustls_allow_any_authenticated_client_builder.
- rustls_client_cert_verifier_optional became
  rustls_allow_any_anonymous_or_authenticated_client_verifier and must be
  constructed from a rustls_allow_any_anonymous_or_authenticated_client_builder.

## 0.10.0 (2023-03-29)

### Added

 - Some new certificate-related error codes starting with RUSTLS_RESULT_CERT_.
   Some new message-related error codes starting with RUSTLS_RESULT_MESSAGE_ (#303).
 - Support for IP addresses in server names (#302).

### Removed

 - RUSTLS_CERT_INVALID_{ENCODING,SIGNATURE_TYPE,SIGNATURE,DATA}. Replaced by
   other RUSTLS_CERT_RESULT_ errors to match upstream rustls (#303).
 - Old "crustls.h" and "libcrustls.a" symlinks to the current "rustls.h" and
   "librustls.a" names (#289).

### Changed

 - rustls_verify_server_cert_params->dns_name became server_name (#303).
 - rustls_server_connection_get_sni_hostname became
   rustls_server_connection_get_server_name (#298).
 - Give a better error message for UnexpectedEof (#284).

## 0.9.2 (2023-02-17)

### Added

 - Added support for Acceptor, allowing more flexible server-side handshake
   handling (#243).

### Fixed

 - Fixed violation of stacked borrows when freeing Arcs, detected by Miri (#283).

### Changed

 - Update minimum supported Rust version to 1.57.0, following rustls (#276).
 - Update rustls (#279).
 - Update list of libraries required to link against (#281).

## 0.9.1 (2022-06-10)

### Fixed

 - rustls_server_config_builder_set_client_verifier and
   rustls_server_config_builder_set_client_verifier_optional: fix a double
   free (#263).
 - rustls_server_connection_get_sni_hostname: actually set \*out_n when SNI
   unavailable (#262).
 - rustls_client_cert_verifier_new and rustls_client_cert_verifier_optional_new:
   change to const and fix some lifecycle comments (#260).
 - Fixed documentation for rustls_certified_key_build (#257).

## 0.9.0 (2022-05-12)

### Added

 - Add ciphersuite and version arrays (#242).
 - Add method to get ciphersuite name (#147).
 - Add static libs on Windows (#249).
 - Added arrays ALL_CIPHER_SUITES, DEFAULT_CIPHER_SUITES, ALL_VERSIONS, and
   DEFAULT_VERSIONS as more convenient alternatives to
   rustls_default_ciphersuites_get_entry(), etc.
 - Add CMake build system (with Windows support) (#253).
 - Add feature for early testing of feature(read_buf) (#248).


### Fixed

 - rustls_is_cert_error now returns true for invalid certificate data
   (this was broken by v0.8.0). It also takes unsigned int as its input
   parameter instead of rustls_result (#227).
 - Avoid creating references to out params (#256).

### Changed

 - rustls_verify_server_cert_callback now returns uint32_t instead of
   rustls_result (#227).
 - rustls_session_store_get_callback and rustls_session_store_put_callback now
   return uint32_t (#227).
 - Update rustls dependency to 0.20.4.

## 0.8.2 (2021-11-13)

### Changed
 - Add a feature, no_log_capture, which inhibits rustls from taking the global
   logger. Useful when built as a Rust dependency.

## 0.8.1 (2021-11-12)

### Changed
 - Setting of ALPN protocols for client configs was broken in the 0.8.0 release.
   This release fixes it.

## 0.8.0 (2021-11-08)

The package name has changed to "rustls-ffi" (from "crustls").
The header file (as installed by `make DESTDIR=/path/ install`)
is now `rustls.h` and the library is `librustls.a`. The old library and header
names are symlinked as part of the install process, to simplify upgrading to the
new version.

If you are importing this as a library from other Rust code, you should import `rustls_ffi`.

### Added
 - rustls_client_config_builder_new_custom and rustls_server_config_builder_new_custom:
   start building a config, with ciphersuites and TLS versions set at initial construction.
 - rustls_default_ciphersuites_get_entry() and
   rustls_default_ciphersuites_len(): get default ciphersuites as opposed to
   all ciphersuites (these happen to be the same today but might not always be).

### Changed

- `rustls-ffi` now imports `rustls` version 0.20, up from rustls 0.19. [View
  the changelog](https://github.com/rustls/rustls#release-history).
- Configuring ciphersuites and TLS versions. Previously these
  could be set using setter methods on the builder object. Now they have
  to be set at the beginning of the config builder process, by calling
  rustls_client_config_builder_new_custom().
- Reading of plaintext from a rustls_connection. When the
  internal plaintext buffer is empty, rustls_connection_read will return
  RUSTLS_RESULT_PLAINTEXT_EMPTY. That means no more plaintext can be read until
  additional TLS bytes are ingested via rustls_connection_read_tls, and
  rustls_connection_process_new_packets is called. Previously this condition was
  indicated by returning RUSTLS_RESULT_OK with out_n set to 0.
- Handling of unclean close and the close_notify TLS alert. Mirroring upstream changes,
  a rustls_connection now tracks TCP closed state like so: rustls_connection_read_tls
  considers a 0-length read from its callback to mean "TCP stream was closed by peer."
  If that happens before the peer sent close_notify, rustls_connection_read will return
  RUSTLS_RESULT_UNEXPECTED_EOF once the available plaintext bytes are exhausted. This is
  useful to protect against truncation attacks. Note:
  some TLS implementations don't send close_notify. If you are already getting length
  information from your protocol (e.g. Content-Length in HTTP) you may choose to
  ignore UNEXPECTED_EOF so long as the number of plaintext bytes was as
  expected.
- `rustls_version` returns a `rustls_str` that points to a static string in
  memory, and the function no longer accepts a character buffer or length.
- `rustls_error` now takes a `unsigned int` instead of rustls_result directly.
  This is necessary to avoid undefined behavior if an invalid enum value is
  passed.
- Some errors starting with RUSTLS_RESULT_CERT_ have been removed, and
  some renamed.
- rustls_client_config_builder_set_protocols is now rustls_client_config_builder_set_alpn_protocols.
- rustls_server_config_builder_set_protocols is now rustls_server_config_builder_set_alpn_protocols.
- rustls_server_config_builder_with_client_verifier and
  rustls_server_config_builder_with_client_verifier_optional are replaced by
  rustls_server_config_builder_set_client_verifier and
  rustls_server_config_builder_set_client_verifier_optional, which are setters
  rather than constructors.
- The documented lifetime for pointers returned by rustls_connection_get_peer_certificate
  and rustls_connection_get_alpn_protocol has been fixed - the pointers those
  functions provide are valid until the next mutating function call on that
  connection.

### Removed

 - rustls_client_config_builder_from_config and
   rustls_server_config_builder_from_config have been removed. These were
   incompatible with the changes to config builders. Previously the notion of
   "config builder" in this library simply meant "A ClientConfig that hasn't yet
   been wrapped in an Arc," so we could use `Clone` to get a copy of one. Now
   "config builder" corresponds to the underlying `ConfigBuilder` in rustls
   (plus some rustls-ffi internal state), so we can't use `Clone` on a
  `ClientConfig` to get one. And we can't manually copy fields from a ClientConfig,
   since some of the necessary fields are private.
 - rustls_client_config_builder_set_versions and
   rustls_client_config_builder_set_ciphersuites are gone - for equivalent
   functionality, use rustls_client_config_builder_new_custom and
   rustls_server_config_builder_new_custom.


## 0.7.2 - 2021-07-06

### Added

  - Adds support for TLS client certificates (servers authenticating clients),
    using the new `rustls_client_config_builder_set_certified_key` API.
    (https://github.com/rustls/rustls-ffi/pull/128)

## 0.7.1 - 2021-06-29

### Changed

  - Fix msvc build (#119, #120)
  - Add licensing information (#117)
  - Silence compiler warning in test client (#124, 125)

## 0.7.0 - 2021-06-24

### Added

  - rustls_connection_write_tls_vectored (#112)
  - rustls_connection_set_log_callback (#107)
  - rustls_client_config_builder methods (#108):
     - `_from_config` `_free` `_use_roots` `_set_versions` `_set_ciphersuites`

### Changed

  - `make` produces optimized builds by default (#114). Use PROFILE=debug for debug builds.
  - As part of supporting logging, this library now has to be built with
    custom RUSTFLAGS. Those flags are provided when built with `make`.

### Removed

  - rustls_client_config_builder_load_native_roots (#110). This removes some
    linking requirements, e.g. for Security.framework on macOS.

## 0.6.1 - 2021-06-04

### Added

 - rustls_certificate_get_der to get bytes of certificate (#103)

### Fixed

 - rustls_connection_get_peer_certificate was returning a dangling pointer.
   This is now fixed by having it return a reference that lives as long
   as the connection does. (#103)

## 0.6.0 - 2021-05-20

### Added

 - Add clone with OCSP for certified key (#85)
 - Make userdata a per-session config (#86). This makes it so callbacks
   can receive data associated with a specific TLS connection, whereas
   before they would receive data associated with a connection config
   (which might be shared across multiple connections).

### Changed

 - The separate rustls_client_session and rustls_server_session types have
   been merged into a single rustls_connection type. Merging these reduces
   duplication in both the API and the implementation, and better reflects
   how the underlying rustls library works. The name change, from session
   to connection, reflects an [upcoming change in the rustls library](rename).
 - The read_tls and write_tls methods now take a callback rather than
   copying bytes into a buffer. This can simplify user code significantly
   and in particular makes it harder for user code to accidentally drop
   bytes from the buffer. This introduces a new rustls_io_error type that
   is an alias for c_int. It wraps a value from `errno`. Both the updated
   read/write functions and the callbacks they receive return rustls_io_error.

[rename]: https://github.com/ctz/rustls/commit/9ee16c4c5970eebf2f88704b9e9eaca37aefbea5

## 0.5.0 - 2021-04-29

### Added

 - ALPN support for clients (#84)
 - Enumeration of ciphersuites (#79)

## 0.4.0 - 2021-03-18

### Added

 - Session storage (#64)
 - TLS version numbers (#65)

### Changed

 - Reading plaintext can now return RUSTLS_RESULT_ALERT_CLOSE_NOTIFY. (#67)

### Removed

 - The rustls_cipher_signature_scheme name lookup. (#66)

## 0.3.0 - 2021-03-11

### Added

 - Expanded error handling: rustls_result has more variants. (#13)
 - Allow configuring custom trusted roots. (#16)
 - Use catch_unwind to prevent panicking across FFI. (#25)
 - Support for TLS servers. (#30)
 - Slice types: rustls_str, rustls_slice_bytes, rustls_slice_str,
   rustls_slice_slice_bytes, and rustls_slice_u16. (#54)
 - Callback for custom certificate verifier. (#51)
 - Callback for client hello inspection. (#50)

### Changed

 - By default, a rustls_client_config trusts no roots. (#13)

### Removed

 - Dependencies on `webpki-roots` and `env_logger`
 - Defensive zeroing when receiving write buffers from C. C code needs to
   ensure write buffers are initialized before handing to crustls. (#57)
