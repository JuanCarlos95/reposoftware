//! Catálogo de permissões, funções padrão e regra de exigência por tipo de evento.
//!
//! Local e central usam estas mesmas funções. O central calcula as permissões efetivas de cada
//! funcionário em cada loja e as replica como lista final; o local nunca recalcula permissões.

use crate::SyncEvent;
use serde_json::Value;
use uuid::Uuid;

/// Permissões existentes. Novas permissões entram aqui, com a migração que as cadastra.
pub const CATALOG: &[&str] = &[
    "sales.perform",
    "sales.cancel",
    "sales.view_history",
    "sales.reprint",
    "discount.apply",
    "discount.apply_above_limit",
    "prices.change",
    "cash.open",
    "cash.close",
    "cash.withdraw",
    "cash.supply",
    "cash.view",
    "stock.view",
    "stock.adjust",
    "stock.transfer",
    "products.create",
    "products.edit",
    "products.deactivate",
    "employees.manage",
    "employees.permissions",
    "reports.sales",
    "reports.finance",
    "reports.export",
];

pub fn is_known(permission: &str) -> bool {
    CATALOG.contains(&permission)
}

/// Função padrão criada em cada empresa. `max_discount_bp` em pontos-base (500 = 5%).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRole {
    pub name: &'static str,
    pub max_discount_bp: i32,
    pub permissions: Vec<&'static str>,
}

pub fn default_roles() -> Vec<DefaultRole> {
    let supervisor = vec![
        "sales.perform",
        "sales.cancel",
        "sales.view_history",
        "sales.reprint",
        "discount.apply",
        "discount.apply_above_limit",
        "prices.change",
        "cash.open",
        "cash.close",
        "cash.withdraw",
        "cash.supply",
        "cash.view",
        "stock.view",
        "stock.adjust",
        "reports.sales",
    ];
    vec![
        DefaultRole {
            name: "operador",
            max_discount_bp: 500,
            permissions: vec![
                "sales.perform",
                "sales.view_history",
                "sales.reprint",
                "discount.apply",
                "cash.open",
                "cash.close",
                "cash.supply",
                "stock.view",
            ],
        },
        DefaultRole {
            name: "supervisor",
            max_discount_bp: 2000,
            permissions: supervisor,
        },
        DefaultRole {
            name: "gerente",
            max_discount_bp: 10000,
            permissions: CATALOG.to_vec(),
        },
    ]
}

/// Permissões que o evento exige, dado o limite de desconto efetivo do operador.
pub fn required_permissions(event: &SyncEvent, discount_limit_bp: i32) -> Vec<&'static str> {
    match event.event_type.as_str() {
        "sale.completed" => {
            let mut required = vec!["sales.perform"];
            let discount = event
                .payload
                .get("discount_bp")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if discount > 0 {
                required.push("discount.apply");
                if discount > discount_limit_bp as i64 {
                    required.push("discount.apply_above_limit");
                }
            }
            required
        }
        "sale.cancelled" => vec!["sales.cancel"],
        _ => vec![],
    }
}

/// Funcionário que autorizou a operação, quando o operador não tem a permissão (autorização especial).
pub fn authorizer(event: &SyncEvent) -> Option<Uuid> {
    event
        .payload
        .get("authorized_by")
        .and_then(Value::as_str)
        .and_then(|text| Uuid::parse_str(text).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncEvent;
    use chrono::Utc;
    use serde_json::json;

    fn sale_with(payload: Value) -> SyncEvent {
        SyncEvent {
            event_id: Uuid::now_v7(),
            tenant_id: Uuid::now_v7(),
            store_id: Uuid::now_v7(),
            device_id: Uuid::now_v7(),
            device_sequence: 1,
            event_type: "sale.completed".into(),
            schema_version: 1,
            aggregate_type: "sale".into(),
            aggregate_id: Uuid::now_v7(),
            occurred_at: Utc::now(),
            payload,
            operator_id: Some(Uuid::now_v7()),
            signature: String::new(),
        }
    }

    #[test]
    fn default_roles_only_use_catalog_permissions() {
        for role in default_roles() {
            for permission in &role.permissions {
                assert!(is_known(permission), "{permission} em {}", role.name);
            }
        }
    }

    #[test]
    fn default_limits_increase_with_role_level() {
        let limits: Vec<i32> = default_roles().iter().map(|r| r.max_discount_bp).collect();
        assert_eq!(limits, vec![500, 2000, 10000]);
    }

    #[test]
    fn gerente_holds_the_whole_catalog() {
        let gerente = default_roles()
            .into_iter()
            .find(|r| r.name == "gerente")
            .unwrap();
        assert_eq!(gerente.permissions.len(), CATALOG.len());
    }

    #[test]
    fn plain_sale_needs_only_sales_perform() {
        let e = sale_with(json!({"total_cents": 100, "currency": "BRL"}));
        assert_eq!(required_permissions(&e, 500), vec!["sales.perform"]);
    }

    #[test]
    fn discount_within_limit_needs_discount_apply_only() {
        let e = sale_with(json!({"total_cents": 100, "currency": "BRL", "discount_bp": 500}));
        assert_eq!(
            required_permissions(&e, 500),
            vec!["sales.perform", "discount.apply"]
        );
    }

    #[test]
    fn discount_above_limit_needs_the_above_limit_permission() {
        let e = sale_with(json!({"total_cents": 100, "currency": "BRL", "discount_bp": 501}));
        assert!(required_permissions(&e, 500).contains(&"discount.apply_above_limit"));
    }

    #[test]
    fn cancellation_needs_sales_cancel() {
        let mut e = sale_with(json!({"sale_id": "x", "reason": "y"}));
        e.event_type = "sale.cancelled".into();
        assert_eq!(required_permissions(&e, 0), vec!["sales.cancel"]);
    }

    #[test]
    fn authorizer_is_read_from_payload() {
        let who = Uuid::now_v7();
        let e = sale_with(
            json!({"total_cents": 1, "currency": "BRL", "authorized_by": who.to_string()}),
        );
        assert_eq!(authorizer(&e), Some(who));
        assert_eq!(
            authorizer(&sale_with(json!({"total_cents": 1, "currency": "BRL"}))),
            None
        );
    }
}
