//! The session CA and the per-host leaf certificates it signs (rcgen `Issuer`).

use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime};

use core_lib::store::hex;
use core_lib::{CaCert, Platform};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use ring::rand::SecureRandom;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::InterceptError;

/// The CA is valid this long; a session longer than this fails its TLS and says so.
pub const CA_VALIDITY: Duration = Duration::from_secs(4 * 3600);
/// Start dates are set this far back, for clocks that run slightly behind.
const BACKDATE: Duration = Duration::from_secs(300);
pub const CA_PEM: &str = "ca.pem";
const CA_KEY: &str = "ca.key";

pub struct SessionCa {
    issuer: Issuer<'static, KeyPair>,
    pub cert: CaCert,
    pub der: CertificateDer<'static>,
    not_after: SystemTime,
}

/// A leaf certificate chain and its private key.
pub struct Leaf {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl SessionCa {
    /// Create the CA with a unique name in `dir`, which becomes owner-only. The key file is owner-only too.
    pub fn create(
        platform: &dyn Platform,
        dir: &Path,
        session: &str,
    ) -> Result<Self, InterceptError> {
        std::fs::create_dir_all(dir)?;
        platform.make_private(dir)?;
        let key = KeyPair::generate()?;
        let name = format!("umberwatch session {session}");
        let mut params = ca_params(&name);
        let now = SystemTime::now();
        let not_after = now + CA_VALIDITY;
        params.not_before = (now - BACKDATE).into();
        params.not_after = not_after.into();
        let serial = random_serial()?;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let cert = params.self_signed(&key)?;

        let pem = dir.join(CA_PEM);
        write_private(platform, &pem, cert.pem().as_bytes())?;
        write_private(platform, &dir.join(CA_KEY), key.serialize_pem().as_bytes())?;
        let der = cert.der().clone();
        Ok(Self {
            issuer: Issuer::new(params, key),
            cert: CaCert {
                pem,
                name,
                sha1: sha1(&der),
                serial: hex(&serial),
            },
            der,
            not_after,
        })
    }

    /// `record --system`: the capture child signs leaves with the CA the parent created in `dir`.
    /// The child never touches a trust store, so the serial is not read back.
    pub fn load(dir: &Path, name: &str, not_after: SystemTime) -> Result<Self, InterceptError> {
        let pem = dir.join(CA_PEM);
        let der = CertificateDer::from_pem_file(&pem)
            .map_err(|e| std::io::Error::other(format!("{}: {e}", pem.display())))?;
        let key = KeyPair::from_pem(&std::fs::read_to_string(dir.join(CA_KEY))?)?;
        Ok(Self {
            issuer: Issuer::new(ca_params(name), key),
            cert: CaCert {
                pem,
                name: name.to_owned(),
                sha1: sha1(&der),
                serial: String::new(),
            },
            der,
            not_after,
        })
    }

    /// When the CA (and every leaf it signs) expires.
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }

    /// A leaf for `host` (a DNS name or an IP address), valid until the CA expires.
    pub fn leaf(&self, host: &str) -> Result<Leaf, InterceptError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.not_before = (SystemTime::now() - BACKDATE).into();
        params.not_after = self.not_after.into();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer)?;
        Ok(Leaf {
            chain: vec![cert.der().clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        })
    }
}

/// The CA's name and limits; the same values sign leaves after `load`.
fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

fn sha1(der: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der).as_ref())
        .to_ascii_uppercase()
}

/// 16 random bytes with the top bit clear, so the serial is a positive number.
fn random_serial() -> Result<[u8; 16], InterceptError> {
    let mut serial = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| std::io::Error::other("the system random source failed"))?;
    if let Some(first) = serial.first_mut() {
        *first &= 0x7f;
    }
    Ok(serial)
}

fn write_private(platform: &dyn Platform, path: &Path, bytes: &[u8]) -> Result<(), InterceptError> {
    let mut file = platform.create_private_file(path)?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}
