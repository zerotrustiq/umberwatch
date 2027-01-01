use crate::Evidence;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SigId(pub String);

/// Index of an `Observation` in the run's observation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObsId(pub usize);

/// A field value that redaction may replace before any writer runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redactable(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    UserContent,
    Identifier,
    Device,
    /// A signature marks this field public: its value may appear in `share/`.
    Public,
    /// No signature names this field.
    Unclassified,
}

impl FieldKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::UserContent => "user_content",
            Self::Identifier => "identifier",
            Self::Device => "device",
            Self::Public => "public",
            Self::Unclassified => "unclassified",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub value: Redactable,
    pub kind: FieldKind,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub signature: SigId,
    pub entity: String,
    pub fields: Vec<Field>,
    pub evidence: Evidence,
    pub observations: Vec<ObsId>,
    /// The signature's report text (vendor statements, what the fields can hold).
    pub note: Option<String>,
}
