use chrono::{DateTime, Utc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LookupKind {
    DnsCname,
    TlsCert,
    /// Address lookup through the system resolver.
    DnsAddr,
}

#[derive(Debug, Clone)]
pub struct Lookup {
    pub host: String,
    pub kind: LookupKind,
    pub result: String,
    pub at: DateTime<Utc>,
}

impl LookupKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::DnsCname => "dns_cname",
            Self::DnsAddr => "dns_addr",
            Self::TlsCert => "tls_cert",
        }
    }
}
