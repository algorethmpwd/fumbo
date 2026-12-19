use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Local certificate authority. The CA private key is generated at runtime,
/// stored only in the user config directory, and never committed to git.
pub struct Ca {
    cert: Certificate,
    key: KeyPair,
    pub cert_pem: String,
    pub dir: PathBuf,
    cache: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

pub fn default_ca_dir() -> PathBuf {
    if let Some(dirs) = directories::ProjectDirs::from("dev", "Fumbo", "Fumbo") {
        return dirs.config_dir().join("ca");
    }
    PathBuf::from(".fumbo-ca")
}

fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

impl Ca {
    pub fn load_or_create(dir: &Path) -> Result<Arc<Self>> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating CA directory {}", dir.display()))?;
        let cert_path = dir.join("ca-cert.pem");
        let key_path = dir.join("ca-key.pem");
        // A partial/corrupt CA on disk (interrupted first run, parallel
        // first starts) must not brick startup: fall through to
        // regenerate instead of erroring on a PEM with no start line.
        let existing = if cert_path.exists() && key_path.exists() {
            (|| -> Result<(Certificate, KeyPair, String)> {
                let key_pem = std::fs::read_to_string(&key_path)?;
                let cert_pem = std::fs::read_to_string(&cert_path)?;
                let key = KeyPair::from_pem(&key_pem).context("parsing CA key")?;
                let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                    .context("parsing CA certificate")?;
                let cert = params
                    .self_signed(&key)
                    .context("rebuilding CA certificate")?;
                Ok((cert, key, cert_pem))
            })()
            .ok()
        } else {
            None
        };
        let (cert, key, cert_pem) = if let Some(existing) = existing {
            existing
        } else {
            let key = KeyPair::generate().context("generating CA key")?;
            let mut params = CertificateParams::new(Vec::<String>::new())?;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(DnType::CommonName, "Fumbo CA");
            params
                .distinguished_name
                .push(DnType::OrganizationName, "Fumbo");
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let cert = params
                .self_signed(&key)
                .context("creating CA certificate")?;
            let cert_pem = cert.pem();
            // Atomic-ish: write temp then rename, so a concurrent or
            // interrupted start never leaves a half-written PEM.
            for (path, contents) in [
                (&cert_path, cert_pem.clone()),
                (&key_path, key.serialize_pem()),
            ] {
                let tmp = path.with_extension(format!(
                    "pem.tmp{}-{:?}",
                    std::process::id(),
                    std::thread::current().id()
                ));
                std::fs::write(&tmp, contents)?;
                if std::fs::rename(&tmp, path).is_err() && !path.exists() {
                    std::fs::rename(&tmp, path)?;
                }
            }
            restrict_permissions(&key_path);
            (cert, key, cert_pem)
        };
        Ok(Arc::new(Ca {
            cert,
            key,
            cert_pem,
            dir: dir.to_path_buf(),
            cache: Mutex::new(HashMap::new()),
        }))
    }

    pub fn cert_path(&self) -> PathBuf {
        self.dir.join("ca-cert.pem")
    }

    /// TLS server config with a leaf certificate for `host`, signed by the CA.
    pub fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        if let Some(cfg) = self.cache.lock().unwrap().get(host) {
            return Ok(cfg.clone());
        }
        let leaf_key = KeyPair::generate().context("generating leaf key")?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        // IP hosts need an IP SAN, DNS hosts a DNS SAN, or browsers reject.
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            params.subject_alt_names = vec![SanType::DnsName(
                host.to_string()
                    .try_into()
                    .context("invalid DNS name for leaf cert")?,
            )];
        }
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        let leaf = params
            .signed_by(&leaf_key, &self.cert, &self.key)
            .context("signing leaf certificate")?;
        let certs = vec![
            CertificateDer::from(leaf.der().to_vec()),
            CertificateDer::from(self.cert.der().to_vec()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let mut config = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .context("TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .context("building TLS server config")?;
        // Offer HTTP/2 first, HTTP/1.1 fallback. The proxy translates h2
        // streams into the internal message model.
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        self.cache
            .lock()
            .unwrap()
            .insert(host.to_string(), config.clone());
        Ok(config)
    }
}

/// The ring provider. rustls deprecated the constructor only because
/// ring has no post-quantum groups; it remains the free, all-OS choice.
#[allow(deprecated)]
pub fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
