//! LDAP connection options

#[cfg(feature = "tls-native-tls")]
pub use native_tls;

#[cfg(feature = "tls-rustls")]
pub use {rustls, rustls_pki_types};

#[cfg(feature = "tls-native-tls")]
use native_tls::TlsConnector;

#[cfg(feature = "tls-rustls")]
use rustls::ClientConfig;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) enum TlsKind {
    #[default]
    Plain,
    #[cfg(tls)]
    Tls,
    #[cfg(tls)]
    StartTls,
}

#[cfg(tls)]
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum TlsBackend {
    #[cfg(feature = "tls-native-tls")]
    Native(TlsConnector),
    #[cfg(feature = "tls-rustls")]
    Rustls(ClientConfig),
}

#[cfg(tls)]
impl Default for TlsBackend {
    #[cfg(all(feature = "tls-native-tls", not(feature = "tls-rustls")))]
    fn default() -> Self {
        Self::Native(TlsConnector::new().unwrap())
    }

    #[cfg(feature = "tls-rustls")]
    fn default() -> Self {
        use rustls_platform_verifier::BuilderVerifierExt;
        use std::sync::Arc;

        Self::Rustls(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_platform_verifier()
                .unwrap()
                .with_no_client_auth(),
        )
    }
}

/// TLS options. The default is a plain connection without TLS
#[derive(Default, Debug)]
pub struct TlsOptions {
    pub(crate) kind: TlsKind,
    #[cfg(tls)]
    pub(crate) backend: Option<TlsBackend>,
    #[cfg(tls)]
    pub(crate) domain_name: Option<String>,
}

#[cfg(tls)]
impl TlsOptions {
    fn new(kind: TlsKind) -> Self {
        Self {
            backend: None,
            kind,
            domain_name: None,
        }
    }

    /// Connect using TLS transport
    pub fn tls() -> Self {
        Self::new(TlsKind::Tls)
    }

    /// Connect using STARTTLS negotiation
    pub fn start_tls() -> Self {
        Self::new(TlsKind::StartTls)
    }

    #[cfg(feature = "tls-rustls")]
    /// Configure rustls backend with a given ClientConfig
    pub fn client_config(mut self, client_config: ClientConfig) -> Self {
        self.backend = Some(TlsBackend::Rustls(client_config));
        self
    }

    #[cfg(feature = "tls-native-tls")]
    /// Configure native-tls backend with a given TlsConnector
    pub fn tls_connector(mut self, tls_connector: TlsConnector) -> Self {
        self.backend = Some(TlsBackend::Native(tls_connector));
        self
    }

    /// Specify a custom domain name to use for SNI match. The default is the connection host name
    pub fn domain_name<S: AsRef<str>>(mut self, domain_name: S) -> Self {
        self.domain_name = Some(domain_name.as_ref().to_owned());
        self
    }
}
