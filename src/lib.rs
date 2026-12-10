#![forbid(unsafe_code)]

//! A self-signed certificate for a lone offline node: no authority, no
//! network, the certificate its own anchor (ADR-0034, the offline row). A
//! technology of `xmip-core-provision`.
//!
//! A peer trusts it by holding the certificate itself as an anchor, which
//! is right for one node and a few tools that know it; a cluster of nodes
//! uses its own authority (`internal-ca`) instead, so a new node is trusted
//! without every other being told.

use std::time::Duration;

use codec::pem;
use provision::{Draft, KeyPair, NAMES, Order, Provisioned, Result, Source, Usage};
use xcore::settings::{Applies, Kind, Presence, Read, Setting, Settings};

/// The technology's module name.
pub const TECHNOLOGY: &str = "xmip-core-provision-self-signed";

/// Every setting `[provision.<purpose>]` takes with `source =
/// "xmip-core-provision-self-signed"`.
pub const SETTINGS: &Settings = &Settings {
    technology: TECHNOLOGY,
    settings: &[
        NAMES,
        Setting {
            name: "lifetime",
            kind: Kind::Duration,
            presence: Presence::Required,
            meaning: "How long the certificate is valid; it is made again at two thirds of it.",
            applies: Applies::Both,
        },
    ],
};

/// A node signing its own certificate.
#[derive(Clone, Copy, Debug)]
pub struct SelfSigned {
    lifetime: Duration,
}

impl SelfSigned {
    /// Self-signed as `settings`, read through [`SETTINGS`], says.
    #[must_use]
    pub fn configured(settings: &Read) -> Self {
        Self {
            lifetime: settings.duration("lifetime"),
        }
    }
}

impl Source for SelfSigned {
    fn technology(&self) -> &'static str {
        TECHNOLOGY
    }

    fn obtain(&self, order: &Order<'_>) -> Result<Provisioned> {
        let subject = order.names.first().map_or_default(String::as_str);
        let key = KeyPair::generate()?;
        let now = provision::now();
        let der = Draft {
            subject,
            names: order.names,
            public_key_info: &key.public_key_info(),
            not_before: now,
            not_after: now.saturating_add(provision::lifetime_seconds(self.lifetime)),
            usage: Usage::Leaf(order.purpose),
        }
        .sign(subject, &key)?;
        let certificate = pem::encode("CERTIFICATE", &der);
        // The chain and the anchor are one certificate, and each is kept.
        Provisioned::new(certificate.clone(), key.pem(), Some(certificate))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    use provision::Purpose;
    use xcore::settings::given;

    use super::*;

    const HOST: &str = "localhost";

    #[test]
    fn the_declaration_is_sound_and_a_lifetime_must_be_given() {
        SETTINGS.assert_sound();
        let written = [given("source", TECHNOLOGY), given("names", HOST)];
        let refused = provision::read("node", &written, &[SETTINGS])
            .expect_err("settings without a lifetime should be refused");
        assert!(refused.to_string().contains("\"lifetime\""), "{refused}");
    }

    #[test]
    fn a_self_signed_node_certificate_is_its_own_anchor_on_mutual_tls() {
        let written = [
            given("source", TECHNOLOGY),
            given("names", HOST),
            given("lifetime", "24h"),
        ];
        let read =
            provision::read("node", &written, &[SETTINGS]).expect("the settings should read");
        let source = SelfSigned::configured(&read.settings);
        let names = vec![HOST.to_string()];
        let order = Order {
            purpose: Purpose::Node,
            names: &names,
            keep: std::path::Path::new("."),
        };
        let held = source.obtain(&order).expect("the certificate should sign");
        assert_eq!(held.renew_at() - held.not_before, 16 * 3600);

        let identity = tls::Identity::from_pem(
            held.chain.as_bytes(),
            held.key.as_bytes(),
            held.anchors.as_deref().unwrap_or_default().as_bytes(),
        )
        .expect("the identity should form");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port should bind");
        let address = listener.local_addr().expect("the address should read");
        let config = Arc::new(
            identity
                .server()
                .expect("the server configuration should form"),
        );
        let accepting = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("a connection should be accepted");
            let mut stream = tls::server(tcp, config).expect("TLS should complete");
            let mut asked = [0; 2];
            stream
                .read_exact(&mut asked)
                .expect("the question should read");
            stream.write_all(&asked).expect("the echo should write");
            stream.flush().expect("the echo should flush");
        });
        let config = Arc::new(
            identity
                .client()
                .expect("the client configuration should form"),
        );
        let tcp = std::net::TcpStream::connect(address).expect("the connection should open");
        let mut stream = tls::client_with(HOST, tcp, config).expect("TLS should complete");
        stream.write_all(b"ok").expect("the question should write");
        let mut echoed = [0; 2];
        stream
            .read_exact(&mut echoed)
            .expect("the echo should read");
        assert_eq!(&echoed, b"ok");
        accepting
            .join()
            .expect("the accepting thread should not panic");
    }
}
