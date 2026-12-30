# 0003 — Funcionários, sessões e auditoria

Status: aceita. Data: 28/12/2026.

## Contexto
Nenhuma operação comercial pode ocorrer sem funcionário identificado. A identidade do operador
precisa sobreviver a quedas de conexão e não pode depender do caixa usado.

## Decisão
1. **Autoridade no central.** Funcionário, senha, bloqueio e associação a lojas são cadastrados
   no central. O local recebe uma réplica (mesmo modelo de caixas).
2. **Senha com Argon2id** (parâmetros padrão da biblioteca, salt aleatório). Só o hash PHC é
   armazenado, no central e na réplica. Mínimo de 8 caracteres.
3. **Associação funcionário ↔ loja** é uma linha por par, com status `active` ou `removed`.
   Um funcionário pode atuar em várias lojas. Mudanças de funcionário geram nova versão em
   **todas** as lojas onde ele está associado.
4. **Login offline.** O local verifica a senha contra a réplica. Não há contato com o central.
5. **Sessão** é um token aleatório de 256 bits, guardado somente como hash, vinculado ao caixa
   onde foi aberta. Expira (padrão 8 horas, configurável por `SESSION_TTL_SECS`).
6. **Revalidação a cada uso:** a sessão só vale se não estiver encerrada, não tiver expirado,
   for do caixa que a usa e o funcionário ainda estiver ativo e associado na réplica atual.
7. **Limite de tentativas** por (usuário, caixa): 5 falhas bloqueiam por 15 minutos naquele caixa.
   Usuário inexistente e senha errada recebem a mesma resposta e gastam o mesmo trabalho
   (hash de referência), para não revelar quais usuários existem.
8. **Operador no evento.** Cada operação comercial carrega `operator_id`, coberto pela assinatura
   do caixa. O local só aceita o evento se houver sessão válida e o operador da sessão for o do
   evento. O central valida, de novo, que o operador está ativo e associado à loja do evento.
9. **Identidade independente do caixa.** O funcionário é identificado pelo `employee_id` do
   central. A sessão é do caixa, mas a operação pertence ao funcionário.

## Auditoria
- Local (`auth_audit`): tentativas de login (ok, falha, bloqueado, bloqueio por tentativas),
  bloqueio de funcionário e encerramento de sessão. Não sincronizada nesta etapa.
- Central: alterações administrativas são versionadas, mas não há tabela de auditoria
  administrativa ainda. Pendência explícita para a etapa de administração (ver relatório).

## Limitações conhecidas
- **Bloqueio offline:** um bloqueio feito no central só chega à loja no próximo pull. Até lá,
  o funcionário continua podendo operar na réplica. Prazo configurável de validade da réplica
  ainda não implementado.
- **Eventos pendentes de funcionário bloqueado** são rejeitados pelo central (`OPERATOR_BLOCKED`).
  Eventos já aceitos permanecem.
- **Relógio do servidor local** determina a expiração de sessões. Um relógio manipulado no PC da
  loja estende sessões. Mitigação prevista na etapa de segurança local.
- **Sem política de senha além do tamanho mínimo.** Troca obrigatória no primeiro acesso e
  expiração periódica não existem.
- **Argon2 síncrono no laço assíncrono.** Verificação de senha bloqueia a thread por dezenas de
  milissegundos. Aceitável no volume de um caixa; deve ir para `spawn_blocking` antes da carga de 20 caixas.
- **Sem permissões (RBAC).** Todo funcionário ativo pode executar qualquer operação. RBAC é a etapa 2 do plano.
