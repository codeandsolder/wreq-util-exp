//! Emulation for different browsers.

pub mod chrome;
pub mod firefox;
pub mod okhttp;
pub mod opera;
pub mod safari;

use typed_builder::TypedBuilder;
#[cfg(feature = "emulation-compression")]
use wreq::header::ACCEPT_ENCODING;
use wreq::{
    Group,
    header::{ACCEPT, ACCEPT_LANGUAGE, HeaderMap, HeaderName, HeaderValue, USER_AGENT},
    http2::{
        HeadersDependency, HeadersPriority, Http2Options, Priorities, Priority, PseudoId,
        PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId,
    },
    tls::{
        AlpnProtocol, AlpsProtocol, EchGrease, EchGreaseAead, ExtensionType, KeyShare, Tls13Cipher,
        TlsOptions, TlsVersion, compress::CertificateCompressor,
    },
};

use super::{
    Emulation, Platform,
    compress::{BrotliCompressor, ZlibCompressor, ZstdCompressor},
};

/// Extract TLS 1.3 suites from the combined browser cipher list in wire order.
///
/// The only TLS 1.3 suites currently defined by BoringSSL are handled; legacy
/// cipher names are left to the separate TLS 1.2 cipher-list setting.
fn tls13_ciphers_in_wire_order(cipher_list: &str) -> Vec<Tls13Cipher> {
    cipher_list
        .split(':')
        .filter_map(|suite| match suite {
            "TLS_AES_128_GCM_SHA256" => Some(Tls13Cipher::AES_128_GCM_SHA256),
            "TLS_AES_256_GCM_SHA384" => Some(Tls13Cipher::AES_256_GCM_SHA384),
            "TLS_CHACHA20_POLY1305_SHA256" => Some(Tls13Cipher::CHACHA20_POLY1305_SHA256),
            _ => None,
        })
        .collect()
}

/// Keep the declared legacy cipher order while separating TLS 1.3 suites.
/// Profile constants contain only ciphers supported by the native provider.
fn legacy_ciphers_in_wire_order(cipher_list: &str) -> String {
    cipher_list
        .split(':')
        .filter(|suite| {
            !matches!(
                *suite,
                "TLS_AES_128_GCM_SHA256"
                    | "TLS_AES_256_GCM_SHA384"
                    | "TLS_CHACHA20_POLY1305_SHA256"
            )
        })
        .collect::<Vec<_>>()
        .join(":")
}

fn build_standard_emulation(
    group: &'static str,
    tls_options: TlsOptions,
    http2_options: Option<Http2Options>,
    default_headers: Option<HeaderMap>,
) -> wreq::Emulation {
    let mut builder = wreq::Emulation::builder().tls_options(tls_options);

    if let Some(http2_options) = http2_options {
        builder = builder.http2_options(http2_options);
    }

    if let Some(headers) = default_headers {
        builder = builder.headers(headers);
    }

    builder.build(Group::new(group))
}

/// TLS 1.3 suites in the order BoringSSL picks when AES hardware is present.
///
/// Profiles that used `aes_hw_override(true)` got this order on every machine,
/// so it is now spelled out instead of following the local CPU.
const TLS13_AES_FIRST: &[Tls13Cipher] = &[
    Tls13Cipher::AES_128_GCM_SHA256,
    Tls13Cipher::AES_256_GCM_SHA384,
    Tls13Cipher::CHACHA20_POLY1305_SHA256,
];

/// ECH GREASE as BoringSSL sends it with AES hardware present.
fn boringssl_ech_grease(enabled: bool) -> Option<EchGrease> {
    enabled.then_some(EchGrease::Aead(EchGreaseAead::AES_128_GCM))
}
