# 0002 — Registro de tipos de evento

Status: aceita. Data: 28/12/2026.

## Contexto
O central aceitava qualquer payload JSON para qualquer tipo. Isso impede validar vendas,
cancelamentos e movimentações de estoque com segurança.

## Decisão
1. Cada tipo é registrado em `sync-contract/src/registry.rs` com: nome, versão de schema,
   tipo de agregado, campos obrigatórios do payload e se exige operador identificado.
2. Tipo não registrado é rejeitado (`UNKNOWN_EVENT_TYPE`), no local e no central.
3. Versão de schema diferente é rejeitada (`SCHEMA_MISMATCH`). Mudança de versão exige novo registro.
4. Operação que exige operador sem `operator_id` é rejeitada (`OPERATOR_REQUIRED`).
5. Payload fora da forma registrada é rejeitado (`INVALID_PAYLOAD`): objeto JSON com campos obrigatórios.
6. Novos tipos entram junto com o módulo que os produz, nunca antes.

## Tipos registrados nesta versão
- `sale.completed` (schema 1, agregado `sale`, exige operador, campos `total_cents`, `currency`).
  Registro provisório da prova de conceito; será formalizado no módulo de vendas (etapa 7).

## Limitações
- Os campos obrigatórios verificam presença, não tipo nem faixa de valores. Validação detalhada
  (inteiros não negativos, moedas válidas) fica para cada módulo.
- O registro vive no código. Não há registro dinâmico nem versionamento por loja.
- Eventos de autenticação (login, logout, bloqueio) **não** são registrados como eventos
  sincronizados. Motivo: o servidor local não possui a chave Ed25519 do caixa e não pode assiná-los.
  Permanecem na auditoria local (ver 0003).
