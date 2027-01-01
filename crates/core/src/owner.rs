/// Who runs a host, as far as the owner steps could tell.
#[derive(Debug, Clone, Default)]
pub struct Owner {
    pub host: String,
    /// Certificate subject O, or the tracker entity matched by an alias suffix.
    pub organization: Option<String>,
    /// Which step found the organization.
    pub found_by: Option<&'static str>,
    pub aliases: Vec<String>,
    /// `Some(false)` when the owner is known and is not the app's vendor.
    pub is_vendor: Option<bool>,
    /// `--offline` ran and the offline steps found nothing.
    pub offline_unknown: bool,
}
