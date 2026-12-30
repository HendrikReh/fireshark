//! Versioned discovery for the native display filter language. Neither a
//! capture nor a running decoder is needed to describe the compiled catalog.
use fireshark_filter::{
    ast::Protocol,
    catalog::{
        FIELD_VERSION, FIELDS, Field, FieldId, IndexCoverage, Introduced, Multiplicity, Presence,
        Privacy, ValueType,
    },
};
use schemars::JsonSchema;
use serde::Serialize;

#[derive(Debug, Serialize, JsonSchema)]
pub struct FilterCatalog {
    pub schema_version: u32,
    pub field_version: u32,
    /// Bare protocol tests, including those without a named field.
    pub protocols: Vec<ProtocolInfo>,
    pub fields: Vec<FieldInfo>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ProtocolInfo {
    pub keyword: &'static str,
    pub aliases: &'static [&'static str],
    pub label: &'static str,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct FieldInfo {
    pub id: u16,
    pub name: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub protocols: Vec<&'static str>,
    pub value_type: &'static str,
    pub multiplicity: &'static str,
    pub presence: &'static str,
    /// "bare" tests truth for booleans and presence otherwise.
    pub operators: Vec<&'static str>,
    pub privacy: &'static str,
    pub introduced: &'static str,
    pub index: &'static str,
}

/// An exact field lookup narrows the fields but keeps protocol aliases available.
pub fn list_fields(name: Option<&str>) -> Result<FilterCatalog, String> {
    let fields = if let Some(name) = name {
        let id = FieldId::from_name(name)
            .ok_or_else(|| fireshark_filter::catalog::unknown_field(name))?;
        vec![FieldInfo::from(id.definition())]
    } else {
        FIELDS.iter().copied().map(FieldInfo::from).collect()
    };
    let protocols = Protocol::ALL
        .iter()
        .map(|p| ProtocolInfo {
            keyword: p.keyword(),
            aliases: p.aliases(),
            label: p.label(),
        })
        .collect();
    Ok(FilterCatalog {
        schema_version: 1,
        field_version: FIELD_VERSION,
        protocols,
        fields,
    })
}

impl From<&Field> for FieldInfo {
    fn from(field: &Field) -> Self {
        Self {
            id: field.id as u16,
            name: field.name,
            label: field.label,
            help: field.help,
            protocols: field.protocols.iter().map(|p| p.keyword()).collect(),
            value_type: match field.value_type {
                ValueType::Integer => "integer",
                ValueType::Boolean => "boolean",
                ValueType::Address => "address",
                ValueType::Mac => "mac",
                ValueType::Text => "string",
            },
            multiplicity: match field.multiplicity {
                Multiplicity::Single => "single",
                Multiplicity::PortPair => "port_pair",
            },
            presence: match field.presence {
                Presence::Frame => "frame",
                Presence::Layer => "layer",
                Presence::TrackedStream => "tracked_stream",
                Presence::Optional => "optional",
                Presence::TcpUrg => "tcp_urg",
                Presence::ClientHello => "client_hello",
                Presence::ServerHello => "server_hello",
                Presence::TlsRecord => "tls_record",
            },
            operators: field
                .value_type
                .operators()
                .iter()
                .map(|op| op.spelling())
                .collect(),
            privacy: match field.privacy {
                Privacy::Metadata => "metadata",
                Privacy::Identifier => "identifier",
                Privacy::Address => "address",
                Privacy::Name => "name",
                Privacy::Content => "content",
            },
            introduced: match field.introduced {
                Introduced::V0_5_1 => "0.5.1",
                Introduced::V0_9_0 => "0.9.0",
                Introduced::V1_0_0Rc2 => "1.0.0-rc.2",
                Introduced::V1_0_2 => "1.0.2",
                Introduced::V1_0_3 => "1.0.3",
                Introduced::Unreleased => "unreleased",
            },
            index: match field.index {
                IndexCoverage::Decode => "decode",
                IndexCoverage::Frame => "frame",
                IndexCoverage::Stream => "stream",
                IndexCoverage::NameCandidate => "name_candidate",
            },
        }
    }
}
