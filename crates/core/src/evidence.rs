/// How directly a finding is proven. Each finding has exactly one level, never upgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Evidence {
    /// Code or a file exists on disk.
    CodePresent,
    /// A contact-history file names the host.
    HostContacted,
    /// The cache holds the request (and its response).
    RequestStored,
    /// NetLog or intercept saw the request live.
    RequestCaptured,
    /// This method cannot see this kind of traffic.
    NotObservable,
}

impl Evidence {
    pub fn id(self) -> &'static str {
        match self {
            Self::CodePresent => "code_present",
            Self::HostContacted => "host_contacted",
            Self::RequestStored => "request_stored",
            Self::RequestCaptured => "request_captured",
            Self::NotObservable => "not_observable",
        }
    }
}
