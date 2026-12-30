# 0004 — RBAC, permissões e autorização especial

Status: aceita. Data: 28/12/2026.

## Contexto
A Etapa 2 exige controle de acesso por função, permissões individuais, permissões por loja,
limites de desconto, autorização especial para cancelamentos e histórico de alterações.
As regras precisam valer no backend, tanto no central quanto no servidor local.

## Decisões

1. **Catálogo fixo no código** (`sync-contract/src/rbac.rs`). Nova permissão entra no catálogo
   e na migração que a cadastra (`rbac_permissions`). Não há criação de permissão em tempo de execução.

2. **Funções padrão por empresa**: `operador` (desconto até 5%), `supervisor` (até 20%, cancela e
   autoriza), `gerente` (catálogo completo, sem limite prático). Criadas com a empresa e reconstituídas
   quando faltam. Funções personalizadas são criadas por cima delas.

3. **Permissões efetivas calculadas no central** e replicadas como lista final por (funcionário, loja):
   `efetivas = união das funções − negações + concessões`. **Negação vence** função e concessão.
   O local recebe a lista pronta e não recalcula nada, o que elimina divergência entre os dois lados.

4. **Limite de desconto** é o maior limite entre as funções atribuídas à loja. Desconto até o limite
   exige `discount.apply`; acima dele exige também `discount.apply_above_limit`.

5. **Permissões por loja**: funções e exceções são atribuídas por loja. Um gateway só enxerga a própria
   loja, então o mesmo funcionário pode ter acessos diferentes em cada uma.

6. **Regra de exigência por tipo de evento** (`required_permissions`): a mesma função serve ao local
   (antes de gravar) e ao central (ao receber). `sale.completed` exige `sales.perform`, mais as de
   desconto quando há `discount_bp`. `sale.cancelled` exige `sales.cancel`.

7. **Autorização especial**: um funcionário com a permissão confirma, por login neste caixa, a operação
   de outro. A aprovação é de uso único, vale 5 minutos, é vinculada ao solicitante e ao caixa, e
   precisa corresponder à permissão faltante e ao `authorized_by` do evento. O autorizador não pode ser
   o próprio solicitante. Uma aprovação consumida por um evento que falhou é devolvida.

8. **Gestão de acesso com ator**. Ator ausente = administrador de host (acesso ao banco e ao CLI).
   Ator presente = funcionário, e o backend exige:
   - gestão de permissões (`employees.permissions`) na loja;
   - não alterar o próprio acesso;
   - não conceder permissão que não possui (para funções, a união das permissões envolvidas);
   - aumentar o limite de desconto exige `discount.apply_above_limit`.

9. **Auditoria**: `rbac_audit` registra toda alteração de função, permissão, atribuição e exceção, com o
   ator. A tabela é somente inserção (trigger bloqueia UPDATE e DELETE).

10. **Revogação e alteração chegam à réplica no próximo pull.** Até lá, a permissão antiga vale no
    local. Mesma limitação da revogação de caixa e funcionário.

## Consequências
- Operações offline com permissão revogada depois são rejeitadas pelo central (`PERMISSION_DENIED`),
  da mesma forma que funcionário bloqueado (ADR 0003).
- O central confere que o `authorized_by` tinha a permissão, mas não que a senha foi digitada:
  essa verificação é feita no local, e a assinatura do caixa cobre o campo.

## Limitações
- O administrador de host é confiável por construção (acesso ao banco e ao CLI). Autenticação de
  administradores (sessões de gestor no painel) é da Etapa 3.
- A permissão `employees.manage` existe no catálogo, mas as operações de cadastro de funcionário ainda
  não verificam o ator. Pendência explícita.
- As permissões de caixa, estoque, produtos, preços e relatórios estão no catálogo e são exigidas
  quando os módulos correspondentes existirem (etapas 5 a 10).
- A aprovação cobre uma permissão por vez.
- Eventos `sale.cancelled` ainda não conferem a existência da venda cancelada: depende do módulo de vendas (etapa 7).
