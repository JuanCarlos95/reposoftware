//! Registro de tipos de evento. Um tipo não registrado não é aceito pelo local nem pelo central.
//!
//! Cada tipo define: versão do schema, tipo de agregado, campos obrigatórios do payload e se a
//! operação exige um funcionário identificado. Novos tipos entram aqui junto com o módulo que os produz.

use crate::SyncEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventTypeSpec {
    pub name: &'static str,
    pub schema_version: u16,
    pub aggregate_type: &'static str,
    pub requires_operator: bool,
    pub required_payload: &'static [&'static str],
}

/// Tipos aceitos nesta versão.
pub const EVENT_TYPES: &[EventTypeSpec] = &[
    EventTypeSpec {
        name: "sale.completed",
        schema_version: 1,
        aggregate_type: "sale",
        requires_operator: true,
        required_payload: &["total_cents", "currency"],
    },
    EventTypeSpec {
        name: "sale.cancelled",
        schema_version: 1,
        aggregate_type: "sale",
        requires_operator: true,
        required_payload: &["sale_id", "reason"],
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryError {
    pub code: &'static str,
    pub message: &'static str,
}

pub fn spec_for(name: &str) -> Option<&'static EventTypeSpec> {
    EVENT_TYPES.iter().find(|spec| spec.name == name)
}

/// Valida o evento contra o registro: tipo, versão, agregado, payload e operador.
pub fn validate(event: &SyncEvent) -> Result<&'static EventTypeSpec, RegistryError> {
    let spec = spec_for(&event.event_type).ok_or(RegistryError {
        code: "UNKNOWN_EVENT_TYPE",
        message: "event type is not registered",
    })?;
    if event.schema_version != spec.schema_version {
        return Err(RegistryError {
            code: "SCHEMA_MISMATCH",
            message: "schema_version differs from the registered version",
        });
    }
    if event.aggregate_type != spec.aggregate_type {
        return Err(RegistryError {
            code: "AGGREGATE_MISMATCH",
            message: "aggregate_type differs from the registered type",
        });
    }
    let payload = event.payload.as_object().ok_or(RegistryError {
        code: "INVALID_PAYLOAD",
        message: "payload must be a JSON object",
    })?;
    if spec
        .required_payload
        .iter()
        .any(|field| !payload.contains_key(*field))
    {
        return Err(RegistryError {
            code: "INVALID_PAYLOAD",
            message: "payload is missing a required field",
        });
    }
    // Desconto, quando informado, é inteiro em pontos-base de 0 a 10000.
    if let Some(discount) = payload.get("discount_bp") {
        match discount.as_i64() {
            Some(bp) if (0..=10_000).contains(&bp) => {}
            _ => {
                return Err(RegistryError {
                    code: "INVALID_PAYLOAD",
                    message: "discount_bp must be an integer between 0 and 10000",
                })
            }
        }
    }
    if spec.requires_operator && event.operator_id.is_none() {
        return Err(RegistryError {
            code: "OPERATOR_REQUIRED",
            message: "this event type requires an identified operator",
        });
    }
    Ok(spec)
}
