# Loja SaaS — Etapa 3 (painel administrativo), sobre as etapas 1 e 2

Fluxo: **caixas (assinam cada evento) → gateway da loja → central (PostgreSQL)**, com réplica
local de caixas autorizados para operação offline.

## Etapa 3: painel administrativo

Operações pelo painel (todas exigem sessão de administrador e recurso da própria empresa):

- Lojas: criar.
- Funcionários: cadastrar, trocar nome, trocar senha, bloquear e reativar, remover da loja, atribuir e remover função, aplicar ou remover exceção de permissão.
- Caixas: autorizar (mostra a credencial uma vez), trocar credencial (mostra a nova uma vez), revogar.
- Gateways: emitir (mostra o token uma vez), revogar.
- Funções: criar, editar permissões e limite de desconto, excluir (se não estiver em uso).

Toda alteração é registrada na auditoria com o administrador como ator (`panel:<id>`). Ver `docs/decisions/0006-atores-e-operacoes-do-painel.md`.

- **Administradores** do painel: `create-admin --tenant <t> --username <u>` (senha pela entrada padrão).
- **API do painel** em `/api/v1/admin`: `login`, `logout`, `me`, `stores`, `stores/{loja}/employees|devices|gateways|sync`, `roles`, `audit`.
- **Aplicação React + TypeScript** em `apps/admin-web` (Vite), com telas de funcionários, caixas, gateways, sincronização, funções e auditoria, e layout responsivo.
- **Workspace pnpm** na raiz (`pnpm-workspace.yaml`), com versões fixas.

Executar:

```bash
cargo run -p central-server -- create-admin --tenant <t> --username gestora   # senha pela entrada padrão
CENTRAL_ADMIN_ORIGIN=http://localhost:5173 cargo run -p central-server          # origem do painel
pnpm install
VITE_API_URL=https://<central>:8081 pnpm --filter @loja/admin-web dev
```

Com o central em HTTPS de PKI própria, o navegador precisa confiar na CA da loja.



## Etapa 2: RBAC e permissões

- **Catálogo de 23 permissões** em `sync-contract/src/rbac.rs`, com funções padrão por empresa: `operador`, `supervisor`, `gerente`.
- **Funções personalizadas** por empresa, atribuídas por loja, com permissões e limite de desconto.
- **Exceções individuais** por loja (`allow` ou `deny`); negação vence.
- **Permissões efetivas** calculadas no central e replicadas; o local não recalcula.
- **Limite de desconto** por função, com `discount.apply_above_limit` para descontos acima dele.
- **Cancelamento** (`sale.cancelled`) exige `sales.cancel`.
- **Autorização especial**: supervisor autentica-se no caixa; aprovação de uso único, com validade, vinculada ao solicitante.
- **Gestão com ator**: operador não concede acesso; ninguém altera o próprio acesso; ninguém concede o que não possui.
- **Auditoria** de alterações de acesso, somente inserção.

Comandos de acesso (todos aceitam `--actor <funcionário>`; sem ele, ação do administrador de host):

```bash
cargo run -p central-server -- create-role --tenant <t> --name <nome> --limit-bp 500 --permission sales.perform
cargo run -p central-server -- set-role-permissions --role <id> --permission ... [--actor <id>]
cargo run -p central-server -- set-role-limit --role <id> --limit-bp 1000 [--actor <id>]
cargo run -p central-server -- delete-role --role <id> [--actor <id>]
cargo run -p central-server -- assign-role --employee <id> --store <loja> --role <id> [--actor <id>]
cargo run -p central-server -- unassign-role --employee <id> --store <loja> --role <id> [--actor <id>]
cargo run -p central-server -- set-override --employee <id> --store <loja> --permission <p> --effect allow|deny|none [--actor <id>]
```

Autorização especial no caixa (HTTPS, com a sessão do operador que solicita):

```bash
curl --cacert ./pki/ca-cert.pem -X POST https://<local>:8443/api/v1/auth/approve \
  -H "authorization: Bearer <credencial-do-caixa>" -H "x-operator-session: <sessão-do-operador>" \
  -H 'content-type: application/json' \
  -d '{"username":"supervisora","password":"...","permission":"sales.cancel"}'   # 201 + approval_id
```

A operação que precisa da aprovação envia `x-approval: <approval_id>`, e o evento declara `authorized_by`
com o identificador do supervisor.

Ver `docs/decisions/0004-rbac-e-autorizacao-especial.md`.

## Etapa 1: o que foi entregue

- **Correção do item 1:** a serialização do payload na assinatura propaga erro, em vez de assinar conteúdo vazio.
- **Decisões registradas** em `docs/decisions/`: tempo dos eventos (0001), registro de tipos (0002), funcionários e sessões (0003).
- **Registro de tipos de evento:** tipo, versão, agregado, payload obrigatório e exigência de operador. Tipo desconhecido é recusado no local e no central.
- **Tempo:** `received_at` no central; eventos com `occurred_at` mais de 5 minutos no futuro são recusados.
- **Funcionários:** cadastro, senha (Argon2id), edição de nome, troca de senha, bloqueio e reativação, associação a uma ou mais lojas.
- **Operador em cada venda:** `operator_id` é coberto pela assinatura do caixa e validado no central (associado, ativo, da loja).
- **Login e sessão no local:** login offline pela réplica, sessão vinculada ao caixa com expiração, logout, revalidação a cada uso.
- **Limite de tentativas:** 5 falhas bloqueiam o usuário naquele caixa por 15 minutos.
- **Auditoria local** de autenticação (`auth_audit`).

Não iniciado: RBAC (etapa 2), interface administrativa (etapa 3), produtos e estoque em diante.

## Decisão de arquitetura

- **O central é a autoridade** sobre empresas, lojas, gateways e caixas autorizados.
- **O servidor local mantém uma réplica SQLite** (caixas, versão, cursor e data da última sincronização).
- **Nada de caixa é criado no servidor local.** O enrolamento local aceita apenas caixas presentes na réplica.
- **Cada evento é assinado pelo caixa** (Ed25519). O gateway transporta o evento, mas não consegue alterar nem reatribuir sua identidade.

## Status

| Verificação | Resultado |
|---|---|
| `cargo fmt --all -- --check` | aprovado |
| `cargo clippy --workspace --all-targets -- -D warnings` | aprovado |
| `cargo check --workspace` | aprovado |
| `cargo test --workspace` | **195 aprovados, 0 reprovados** (PostgreSQL 17 real, HTTPS real) |
| Painel: `pnpm typecheck` e `pnpm build` | aprovados |
| Binário real: login, sessão, CORS por origem, logout | verificado com `curl` |
| Binários reais: cadastro de funcionário, login, limite de tentativas, bloqueio propagado, auditoria | verificado |
| Binários reais: cadastro, sync, revogação, HTTP recusado, token errado, central parado | verificado |

## Escopo desta entrega (etapa 2)

- Migrações versionadas no central (`schema_migrations`, com trava consultiva) e no local.
- Tabelas `tenants`, `stores`, `store_gateways` e `store_devices` no PostgreSQL.
- Credenciais de gateway e de caixa guardadas apenas como hash SHA-256.
- Administração no central: cadastro de empresa, loja, gateway e caixa; revogação de ambos.
- Pull de caixas para o local com cursor monotônico e versão por alteração.
- Validação individual de cada evento no central (ver abaixo).
- Lotes com eventos de vários caixas; sequências independentes por caixa.
- Envio do local validado contra o lote antes de marcar qualquer evento como sincronizado.

Não iniciado nesta etapa: funcionários, sessões, RBAC, vendas, interface, DPAPI, teste de carga.

## Modelo de confiança

| Identidade | Quem prova | Como | Onde fica |
|---|---|---|---|
| Gateway | bearer token com o central | SHA-256 do token em `store_gateways` | central |
| Caixa (API local) | bearer com a credencial do caixa | SHA-256 do token na réplica (`devices.token_hash`) | central e réplica |
| Caixa (evento) | assinatura Ed25519 | chave pública em `store_devices` e na réplica | central e local |

### Credencial única por caixa

Cada caixa tem **uma única credencial aleatória de 256 bits**, gerada pelo CSPRNG do sistema operacional e entregue ao caixa uma única vez. Ela cumpre duas funções:

1. **Bearer** na API local. O servidor local calcula SHA-256 do token recebido e compara com o hash da réplica.
2. **Semente da chave de assinatura**, por derivação HKDF-SHA-256.

A credencial **não é usada diretamente como chave privada Ed25519**. A chave é derivada assim:

| Parâmetro | Valor |
|---|---|
| Função | HKDF-SHA-256 (RFC 5869) |
| IKM | credencial do caixa (32 bytes) |
| salt | `loja-saas sync credential salt v1` (ASCII, público e fixo) |
| info | `loja-saas ed25519 event signing key v1|` seguido de `device_id` (16 bytes) |
| L | 32 bytes, usados como semente Ed25519 |

O `info` liga a chave à identidade do caixa: o mesmo segredo associado a outro `device_id` gera outra chave. A derivação tem um vetor de teste calculado com uma implementação independente em Python, para que uma mudança acidental no algoritmo seja detectada.

### O que cada parte armazena

- **Central:** `token_hash` (SHA-256 da credencial) e a **chave pública Ed25519**. A credencial em claro é mantida apenas em memória durante o cadastro ou a rotação, e é exibida ao operador uma única vez.
- **Réplica local:** `token_hash` e chave pública, recebidos do central.
- **Gateway:** não recebe a credencial de nenhum caixa. Recebe somente `token_hash` e chave pública, que **não permitem** se passar pelo caixa: o bearer é a pré-imagem do hash, e a assinatura exige a semente derivada da credencial.

### Rotação e revogação

**Rotação** (`rotate-device`): o central gera uma nova credencial, recalcula `token_hash` e chave pública, e atribui nova versão. Após o próximo pull, a réplica troca os dois valores:

- a credencial antiga deixa de servir como bearer na réplica;
- a chave Ed25519 antiga deixa de verificar eventos novos;
- eventos já aceitos continuam sendo duplicatas, pois a deduplicação acontece antes da verificação de assinatura.

**Revogação** (`revoke-device`): o caixa passa a `revoked`; o bearer e a assinatura são recusados.

**Procedimento de rotação:** sincronizar a outbox antes de rotacionar. Eventos pendentes assinados com a chave antiga são rejeitados com `BAD_SIGNATURE` após a rotação, e ficam registrados na outbox com esse motivo. Nenhum é descartado em silêncio, mas o operador deve tratá-los. Eventos que o caixa gerou antes do pull da rotação e que ainda estavam pendentes são o caso típico.

**Janela de rotação:** até a réplica receber o pull, a credencial antiga continua aceita localmente. Esta é uma limitação conhecida; a validade da réplica é a mesma da revogação offline.

### Comprometimento do dispositivo

A decisão de usar uma credencial única tem uma consequência que deve ser conhecida: **quem obtém a credencial completa do caixa (memória, arquivo ou o próprio dispositivo) obtém as duas capacidades**, a de usar a API local e a de assinar eventos. Não há separação entre elas nesta etapa.

Na prática, o comprometimento exige:

1. revogar o caixa no central (imediato no central, propagado no próximo pull);
2. cadastrar um novo `device_id` para o equipamento, se a suspeita atingir o caixa físico;
3. avaliar os eventos aceitos no período: eles foram assinados pela chave comprometida e não podem ser distinguidos dos legítimos pela assinatura.

Esse risco é aceito para simplicidade operacional, sem DPAPI, HSM ou duas credenciais. A proteção local da credencial é o ponto a reforçar quando o caixa tiver cliente próprio.

### Validação de cada evento no central

Ordem das verificações (a primeira falha determina o código):

1. Já recebido com o mesmo conteúdo → `duplicate` (idempotente, mesmo se o caixa foi revogado depois).
2. Mesmo `event_id` com conteúdo diferente → `EVENT_ID_REUSED` (sem revelar o conteúdo armazenado).
3. Forma inválida → `INVALID_EVENT`.
4. `tenant_id` diferente do gateway → `TENANT_MISMATCH`.
5. `store_id` diferente do gateway → `STORE_MISMATCH`.
6. Caixa desconhecido, de outra loja ou de outro tenant → `DEVICE_NOT_AUTHORIZED` (mesma resposta, sem revelar a existência de identificadores de outras lojas).
7. Caixa revogado → `DEVICE_REVOKED`.
8. Assinatura inválida (qualquer campo alterado, inclusive `device_id`) → `BAD_SIGNATURE`.
9. Sequência já usada por outro evento do caixa → `SEQUENCE_CONFLICT`.

Cada evento é tratado isoladamente: uma rejeição não interrompe o lote.

## Protocolo

`PROTOCOL_VERSION = 2`. Mudanças em relação à versão 1:

- `PushRequest` não tem mais `device_id`: o lote pode conter eventos de vários caixas.
- `SyncEvent` tem `signature`, obrigatória para o central.
- Versão 1 é recusada com `400`. Não há compatibilidade silenciosa.
- Novos endpoints: `GET /api/v1/gateway/devices?since=N` (pull de caixas) no central.

### Validação da resposta no local

Antes de marcar qualquer evento, o local confirma que a resposta:

- tem a versão de protocolo esperada;
- só menciona ids que estavam no lote enviado;
- não repete um id, nem o coloca em duas categorias.

Resposta inválida não altera nada e registra uma tentativa falha. Eventos sem resposta permanecem pendentes.

## Funcionários

Cadastro e administração no central (a senha é lida da entrada padrão, para não ir ao histórico do shell):

```bash
echo "senha-inicial" | cargo run -p central-server -- create-employee --tenant <t> --username maria --name "Maria" --store <loja> [--store <outra>]
echo "nova-senha"    | cargo run -p central-server -- set-employee-password --employee <id>
cargo run -p central-server -- rename-employee --employee <id> --name "Maria Silva"
cargo run -p central-server -- block-employee --employee <id>
cargo run -p central-server -- unblock-employee --employee <id>
cargo run -p central-server -- assign-employee --employee <id> --store <loja>
cargo run -p central-server -- unassign-employee --employee <id> --store <loja>
```

No servidor local:

```bash
cargo run -p local-server -- sync-devices      # caixas e funcionários da loja
```

Login de operador (com a credencial do caixa e HTTPS na LAN):

```bash
curl --cacert ./pki/ca-cert.pem -X POST https://<local>:8443/api/v1/auth/login \
  -H "authorization: Bearer <credencial-do-caixa>" -H 'content-type: application/json' \
  -d '{"username":"maria","password":"..."}'          # 200 + token | 401 | 423 bloqueado | 403 funcionário bloqueado
```

A venda exige o token de sessão no cabeçalho `x-operator-session`, e o `operator_id` do evento precisa ser o da sessão.

Variáveis novas: `SESSION_TTL_SECS` (padrão 28800).

## Migrações

Central (`apps/central-server/migrations/`):

- `0001_sync_events.sql`: já existente.
- `0002_devices.sql`: já existente (substituída pela 0003).
- `0003_gateways_devices.sql`: remove `devices`, cria `tenants`, `stores`, `store_gateways`, `store_devices`, a sequência `sync_change_seq` e adiciona `gateway_id` e `signature` em `sync_events`.
- `0004_employees.sql`: cria `employees` e `employee_store_assignments`; adiciona `operator_id` e `received_at` em `sync_events`.

Local (`apps/local-server/migrations/`):

- `0001_outbox.sql`, `0002_caixa_devices.sql`: já existentes.
- `0003_device_replica.sql`: remove `caixa_devices`, cria `devices` (réplica), `sync_state` e adiciona `signature` em `outbox`.
- `0004_employees_sessions.sql`: cria a réplica `employees`, `operator_sessions`, `login_attempts`, `auth_audit`; adiciona `operator_id` em `outbox` e cursor de funcionários em `sync_state`.

Bancos criados pelo spike 0.3 ou 0.4 não são migrados: o spike não tinha dados reais. Recrie-os.

## Testes

```bash
docker compose up -d postgres
export DATABASE_URL='postgres://loja:loja_dev_only@127.0.0.1:5432/loja_saas'
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Sem `DATABASE_URL`, os testes que usam PostgreSQL falham com mensagem explícita.

### Cobertura

- **Contrato (sync-contract, 9):** derivação HKDF com vetor independente; hash de senha Argon2id; registro de tipos.
- **Derivação (incluída acima):** vetor de referência HKDF independente; a chave depende da credencial e do `device_id`; a credencial não é a chave privada nem seu hash; formatos inválidos recusados; credenciais com 256 bits.
- **Transporte (7):** CA da loja, outra CA, nome fora do certificado, HTTP simples, raízes públicas, bind fora do loopback, PKI sem nomes.
- **Central (48, PostgreSQL + HTTPS):** inclui registro de tipos, tolerância de relógio, operador autorizado e bloqueado, replicação de funcionários com hash apenas, edição de nome.
  - gateway sem token, com token inválido, revogado;
  - aceitação, retransmissão idêntica, retransmissão com nanossegundos;
  - `event_id` com conteúdo alterado; `event_id` de outro tenant (sem vazamento);
  - tenant e loja forjados; caixa desconhecido; caixa de outra loja; caixa de outro tenant;
  - caixa revogado; evento anterior à revogação continua duplicata;
  - assinatura adulterada com id novo; gateway trocando o `device_id` (`BAD_SIGNATURE`);
  - colisão de sequência; evento inválido isolado; lote com vários caixas com sequências independentes;
  - um evento ruim não bloqueia os bons; limite de 100 eventos; protocolo v1 recusado;
  - oito reenvios simultâneos gravam uma vez; cinco caixas enviando ao mesmo tempo;
  - cadastro com loja de outro tenant e tenant inexistente recusados;
  - pull restrito à loja do gateway, incremental, com revogação propagada; gateway revogado não puxa.
  - rotação: credencial antiga gera `BAD_SIGNATURE`, nova aceita, histórico idempotente, réplica recebe novo hash e nova chave; caixa revogado não rotaciona; central guarda somente hash.
- **API local (8, HTTPS):** health público; sem token; token inválido; caixa não cadastrado na réplica; caixa autorizado grava; caixa não grava como outro (403); assinatura forjada (422); caixa revogado bloqueado na hora; cliente fora da PKI.
- **Canal local → central (8, HTTPS):** CA correta entrega; CA errada não envia nada; certificado expirado recusado (com controle válido aceito); nome incorreto; raízes públicas; central indisponível mantém pendente; HTTP recusado.
- **Outbox local (11):** durabilidade; queda mantém pendente com tentativas; recuperação; duplicata; rejeitado não reenvia; token errado; resposta com id estranho não é confiada; envios concorrentes; ordem de inserção; API inválida sem gravar; sequência única local.
- **Autenticação local (14):** login e sessão vinculada ao caixa; limite de tentativas e expiração do bloqueio; sessão expirada; logout; funcionário bloqueado ou removido derruba sessões; troca de senha; réplica guarda só o hash; auditoria; réplica recusa funcionário de outra loja; venda exige sessão e operador igual ao da sessão; endpoint de login distingue bloqueio.
- **Integração real, central e local (20, PostgreSQL + HTTPS):** inclui funcionário offline após sincronização, bloqueio central chegando à réplica, venda offline de operador bloqueado depois rejeitada sem bloquear outros, troca de senha e lote com dois operadores.
  - cadastro central sincroniza para a réplica;
  - caixa só entra depois do sync; caixa não cadastrado nunca entra;
  - revogação central propagada para a réplica e bloqueia a API local;
  - operação offline de caixas previamente autorizados, com envio posterior;
  - lote com três caixas, duas sequências cada;
  - cinco envios concorrentes sem duplicação;
  - evento adulterado injetado na outbox: rejeitado pelo central;
  - colisão de sequência enviada diretamente: `SEQUENCE_CONFLICT`;
  - caixa de outra loja: rejeitado, sem bloquear o evento legítimo na mesma fila;
  - caixa revogado com eventos pendentes: rejeitados, sem bloquear os demais;
  - queda de conexão: evento pendente, tentativas registradas, sincronizado depois;
  - réplica recusa caixa de outra loja.
  - rotação propagada à réplica: token antigo bloqueado após o pull, novo token aceito, evento antigo pendente rejeitado com motivo.

### Mudanças de semântica nos testes anteriores

Os testes da etapa 1 foram adaptados, não removidos. Mesmo cenário, novo contrato:

- *"batch device must match credential"* (403 por lote): substituído pela validação individual por evento. O mesmo cenário agora gera `DEVICE_NOT_AUTHORIZED` por evento, e o lote continua aceito para os caixas válidos.
- *"revoked device is locked out"*: agora o bloqueio é do gateway (`revoked_gateway_is_locked_out`), e o do caixa é individual (`revoked_device_is_rejected_for_new_events`).
- *"pending events are sent in device sequence order"*: renomeado para `pending_events_keep_insertion_order`. A ordem de envio é a de inserção; o central não depende da ordem entre caixas.
- *"enrolled caixa"* e *"enroll-caixa"*: a criação de caixa no local foi removida por decisão de arquitetura.

## Executar

Administração no central (acesso ao host e ao banco; a interface administrativa vem na etapa de RBAC):

```bash
cargo run -p central-server -- create-tenant --name "Rede Exemplo"
cargo run -p central-server -- create-store --tenant <tenant> --name "Loja Centro"
cargo run -p central-server -- enroll-gateway --tenant <tenant> --store <loja>      # token único
cargo run -p central-server -- authorize-device --tenant <tenant> --store <loja> --label caixa-01  # credencial única
cargo run -p central-server -- rotate-device --device <id>          # nova credencial, exibida uma vez
cargo run -p central-server -- revoke-device --device <id>
cargo run -p central-server -- revoke-gateway --gateway <id>
```

Central em HTTPS na LAN:

```bash
cargo run -p transport --bin loja-pki -- init --dir ./pki-central --san 127.0.0.1 --san 192.168.0.20
CENTRAL_BIND=192.168.0.20:8181 CENTRAL_TLS_CERT=./pki-central/server-cert.pem \
  CENTRAL_TLS_KEY=./pki-central/server-key.pem cargo run -p central-server
```

Servidor local:

```bash
export LOCAL_DATABASE_URL='sqlite://loja-local.db'
export GATEWAY_TOKEN='<token do enroll-gateway>'
export CENTRAL_BASE_URL='https://192.168.0.20:8181'
export CENTRAL_CA_CERT='./pki-central/ca-cert.pem'
cargo run -p local-server -- sync-devices     # uma vez: popula a réplica
cargo run -p local-server                     # serve a API e sincroniza a cada SYNC_INTERVAL_SECS
```

A credencial do caixa é entregue ao caixa pelo operador. O caixa usa essa credencial como bearer na API local e para assinar cada evento. Ainda não há cliente de caixa nesta etapa: os eventos são assinados pelo código de teste.

## Limitações conhecidas

### Etapa 3 (primeira fatia)
- **Verificação de navegador pendente**: fluxos de tela não foram testados em navegador real nesta entrega.
- **Sem papéis dentro do painel**: qualquer administrador da empresa executa todas as operações.
- **Auditoria de operações de cadastro não é atômica** com a operação (gravações em transações separadas).
- **Sem criação de empresa pelo painel**: pelo CLI do host.

### Etapa 2
- **Administrador de host é confiável** por construção; autenticação de gestores é da Etapa 3.
- **`employees.manage` não é verificado** nas operações de cadastro de funcionário (pendência).
- **Permissões de caixa, estoque, produtos, preços e relatórios** existem no catálogo e serão exigidas pelos módulos (etapas 5 a 10).
- **Aprovação cobre uma permissão por vez.**
- **`sale.cancelled` não confere a existência da venda** até o módulo de vendas.
- **Verificação de senha do supervisor** é local; o central confere apenas que o autorizador tinha a permissão.

### Etapa 1
- **Bloqueio offline**: chega à loja no próximo pull; até lá, o funcionário opera na réplica. Sem prazo configurável de validade da réplica ainda.
- **Auditoria administrativa** do central é só versionamento; não há tabela de auditoria de quem alterou o quê.
- **Sem RBAC**: qualquer funcionário ativo pode executar qualquer operação.
- **Sem política de senha** além do tamanho mínimo: sem troca no primeiro acesso nem expiração.
- **Relógio do PC da loja** define a expiração das sessões.
- **Argon2 síncrono** no laço assíncrono; deve ir para `spawn_blocking` antes da carga de 20 caixas.
- **Eventos de autenticação não são sincronizados** (sem chave do caixa no local). Ver ADR 0002.

### Herdadas do spike


- **Revogação offline.** Uma revogação feita no central só chega à loja no próximo pull com conexão. Até lá, o caixa revogado continua operando na réplica local. Esta é a limitação documentada da seção 7 da pauta. O prazo configurável de validade da réplica ainda não está implementado.
- **Corrida entre checagem e gravação.** Uma revogação concorrente com a gravação de um evento pode aceitá-lo, pois a checagem de revogação e o `INSERT` não são atômicos. A janela é pequena e não afeta a integridade: a revogação vale para os eventos seguintes.
- **Eventos pendentes de caixa revogado** são rejeitados (`DEVICE_REVOKED`). Essa é a política escolhida; eventos já aceitos permanecem.
- **Credencial do caixa em arquivo.** Ainda sem DPAPI (etapa de segurança local). Decisão desta etapa: sem DPAPI, HSM ou duas credenciais.
- **Admin por CLI.** Sem interface nem autenticação de administrador (vem com RBAC).
- **Rotação de credencial de gateway** ainda não existe; só a do caixa. A rotação do caixa exige o procedimento de sincronização da outbox descrito acima.
- **Chaves e credenciais de teste** são geradas em tempo de execução; nada é versionado.
- **Pull de caixas** entrega hashes e chaves públicas para o gateway da loja. Isso não permite se passar por um caixa, mas é metadado sensível; a exposição fica restrita ao TLS e à autenticação do gateway.
