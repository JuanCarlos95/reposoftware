# 0006 — Atores de alteração e operações do painel

Status: aceita. Data: 29/12/2026.

## Contexto
As regras de acesso (ADR 0004) distinguiam apenas "administrador de host" (`None`) e funcionário.
Com o painel, alterações passam a ser feitas por administradores da empresa. A auditoria precisa dizer
quem fez cada operação, e as operações do painel precisam obedecer as mesmas regras de acesso.

## Decisões

1. **Três atores explícitos** (`rbac::Actor`):
   - `Host`: administrador de host (banco e CLI). Ignora as regras de ator. Registrado como `host`.
   - `Employee(id)`: funcionário de loja. Sujeito às regras de ator (não altera o próprio acesso, não
     concede o que não possui).
   - `Panel(id)`: administrador do painel. Atua como administrador da empresa. Registrado como `panel:<id>`.

2. **Compatibilidade**: funções públicas aceitam `impl Into<Actor>`. `Option<Uuid>` continua válido
   (`None` → `Host`, `Some` → `Employee`), então chamadas existentes não mudaram.

3. **Escopo de empresa antes de qualquer operação.** Cada endpoint de alteração confere que o recurso
   pertence à empresa do administrador. Recurso de outra empresa responde 404, sem revelar que existe.
   Isso vale também para lojas, funções e autorizações de caixa.

4. **Credenciais uma única vez.** Caixa autorizado, caixa com credencial trocada e gateway emitido
   devolvem a credencial somente na resposta da operação. Não são armazenadas em claro nem gravadas na
   auditoria. A senha de funcionário também fica fora da auditoria.

5. **Auditoria de toda alteração.** Operações de acesso (funções, permissões, exceções) são registradas
   pelas próprias regras de `rbac.rs`. Operações de cadastro, bloqueio, senha, nome, associação, caixa e
   gateway são registradas por `record_audit`, com o administrador como ator. Como são gravações em
   transações separadas, uma falha entre a operação e o registro de auditoria não é coberta; isso fica
   registrado como limitação.

6. **Painel sem papéis internos.** Todo administrador da empresa executa todas as operações do painel.
   A distinção entre gestor de acesso e operador administrativo fica para uma etapa posterior.

## Consequências
- O administrador do painel não tem "nível de acesso de funcionário": não há como uma conta de painel
  conceder algo além do que a empresa inteira permite, porque o painel não é restringido pelas funções
  de loja. Isso é intencional nesta fase e deve ser revisto antes de haver mais de um perfil de gestão.
- Auditoria registra o identificador do administrador, não o nome. A tela de auditoria mostra o
  identificador abreviado.
