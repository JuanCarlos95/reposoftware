# 0005 — Painel administrativo e autenticação de administradores

Status: aceita (primeira fatia da Etapa 3). Data: 28/12/2026.

## Contexto
A administração do sistema era feita só por CLI, com acesso ao host. O plano exige um painel
responsivo para computador e celular. Antes disso, o painel precisa de autenticação própria.

## Decisões

1. **Administradores são separados dos funcionários de loja.** `admin_users` pertence a uma empresa
   e tem acesso aos dados dessa empresa no painel. Funcionários continuam sendo identidades de operação
   (caixa, venda), sem poder administrativo por padrão.

2. **Sessão do painel**: token aleatório de 256 bits, guardado só como hash, com validade de 8 horas.
   O navegador guarda o token apenas em memória (sem `localStorage`): ao fechar a aba, a sessão termina.

3. **Bloqueio**: 5 falhas bloqueiam o usuário por 15 minutos. Usuário inexistente e senha errada recebem
   a mesma resposta e gastam o mesmo trabalho de verificação.

4. **Escopo de empresa vem da sessão**, nunca do pedido. Lojas de outra empresa respondem 404, sem
   revelar que existem.

5. **Leituras primeiro**. A primeira fatia entrega login, logout e consulta: lojas, funcionários, caixas,
   gateways, situação de sincronização, funções e auditoria. As operações de alteração ficam para a próxima
   fatia, para que cada uma passe pelas mesmas regras de ator já validadas no CLI.

6. **Nenhuma credencial sai da API**: não há hash de senha, hash de token, chave pública nem credencial
   de caixa ou gateway em nenhuma resposta. Testado por busca no corpo das respostas.

7. **CORS restrito**: a origem do painel é configurada por `CENTRAL_ADMIN_ORIGIN`. Só essa origem recebe
   o cabeçalho de liberação; origens estranhas não recebem nenhum.

8. **Sincronização vista pelo central**: o central conhece a versão mais recente do cadastro e os itens
   ativos. Não conhece o momento em que cada loja recebeu as alterações; a tela diz isso explicitamente.

## Consequências
- Operações de alteração pelo painel reutilizam as funções de `rbac.rs` e `admin.rs`, com ator igual ao
  do administrador logado (hoje o ator de alterações feitas pelo CLI continua sendo informado manualmente).
- Administrador bloqueado perde todas as sessões imediatamente.

## Limitações
- Sem alteração pelo painel (cadastro, bloqueio, funções). Ainda só via CLI.
- Sem papéis dentro do painel: todo administrador da empresa tem acesso total de leitura.
- Sem recuperação de senha de administrador.
- Sem interface de criação de empresa: empresas são criadas pelo CLI do host.
- O painel não foi testado em navegador real nesta entrega (ver relatório).
