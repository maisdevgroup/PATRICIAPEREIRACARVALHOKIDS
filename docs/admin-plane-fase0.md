# Plano de implementação — Fase 0: camada *admin-plane* (aditiva) no site-patricia

> **O que é.** A Fase 0 do consulmenos é **só no repositório do site** (`sp-seg`). Prepara o site-patricia
> para ser gerenciado pelo console: expõe a `/api/admin-plane/*` (chamada **só** pelo consulmenos, com
> chave por-site) e o par de rotas de **convite de admin** — resolvendo a dor real de *"admin com senha
> perdida e sem recuperação"*. **Nada do console (consulmenos) entra aqui.**
>
> **Este documento é o plano que guiou a Fase 0; o código veio no mesmo PR.** Deriva de `consulmenos-design.md`
> §4.4 e §8 (Fase 0), aterrado nas linhas reais do `worker/index.ts` e `worker/crypto.ts` atuais.
>
> **Não depende das decisões em aberto** (Cloudflare Access, MFA, nº de operadores, Ed25519): essas são
> do console (Fase 1+). A única pergunta que toca a Fase 0 é a **#8 — canal de notificação à clínica**
> (ver §11). Tudo o mais necessário já está respondido no desenho (migração `0004` livre; ponto de
> dispatch confirmado).

Baseline: `sp-seg` (site-patricia-carvalho), Worker servindo `patriciagastroped.com`. Referências de
linha são âncoras do estado atual do arquivo (podem deslocar ao editar — guie-se pelos nomes de função).

---

## 0. Princípios e barreiras invioláveis (não negociáveis)

Estas valem em **todos** os passos abaixo. Se um passo colidir com uma delas, o passo está errado.

1. **Só migrações ADITIVAS.** Não tocar em `0001`/`0002`/`0003` (já publicadas). A `0004` só **cria**
   tabela nova e **adiciona** colunas nulas. Nada de `DROP`, `NOT NULL` novo em tabela existente, nem
   reescrita de linha existente.
2. **Não mexer no caminho do paciente.** A Fase 0 **não toca** em `contaApi`, `consulFetch`, no escopo
   por `integration_id`, no "id do paciente vem sempre da sessão", nem na reconferência de `patient_id`
   em `/receitas/:id`. Só **acrescenta** o roteador admin-plane + convite de admin + ajustes aditivos no
   login de admin.
3. **Comportamento preservado para o admin de hoje.** `setup`, `/conta` e integrações continuam
   idênticos; as colunas novas nascem nulas; o login do admin ativo atual segue funcionando igual.
4. **`npm run lint` + `npm run build` limpos** antes de qualquer publicação.
5. **PBKDF2 fica em 100k** (teto do Workers — `crypto.ts:8`, `docs/seguranca-portal.md §3`). Reusar o
   hashing existente; não tentar reforçar o KDF.
6. **Deploy/migração `--remote` só no TERMINAL DO APP e só com "pode publicar" explícito do usuário**
   (conta própria da Patrícia — ver §10). O secret vai por fora de banda.
7. **PR para `main` no fim.** Sem dados reais em teste.

---

## 1. Migração `0004_admin_plane.sql` (aditiva)

Criar `migrations/0004_admin_plane.sql` com **exatamente** o escopo aditivo do desenho §4.4:

```sql
-- Convites de admin originados pelo consulmenos (NÃO usa ADMIN_SETUP_TOKEN).
CREATE TABLE admin_invites (
  token_hash TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,                         -- 'create' (admin novo) | 'reset' (senha perdida)
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  admin_id TEXT,                              -- admin_users.id, preenchido quando kind='reset'
  origin TEXT NOT NULL DEFAULT 'console',
  created_by TEXT,                            -- id do operador (opaco para o site)
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
-- Colunas aditivas (nulas) — NÃO alteram linhas existentes.
ALTER TABLE admin_users    ADD COLUMN disabled_at INTEGER;          -- soft-disable
ALTER TABLE admin_users    ADD COLUMN last_login_at INTEGER;        -- preenchido no login
ALTER TABLE admin_users    ADD COLUMN password_changed_at INTEGER;  -- preenchido no set/rehash
ALTER TABLE admin_sessions ADD COLUMN ip TEXT;
ALTER TABLE admin_sessions ADD COLUMN user_agent TEXT;
```

**Por que `admin_invites` e não reusar `admin_users`:** a `0001` define `password_hash TEXT NOT NULL`, e
o D1/SQLite não remove `NOT NULL` sem reconstruir a tabela (proibido pela barreira 1). O admin convidado
nasce em `admin_invites` e só vira `admin_users` **no aceite**.

**Aceite:**
- **Critério:** `wrangler d1 migrations list` mostra a `0004` pendente; aplicada, as colunas existem e as
  linhas atuais de `admin_users`/`admin_sessions` seguem intactas (colunas novas = `NULL`).

---

## 2. Helpers reusados (sem reinventar)

Tudo já existe em `worker/crypto.ts` — **reusar**:
- `sha256()` — hash do token de convite e da chave de serviço.
- `constantTimeEqual()` (`crypto.ts:39`) — comparar `Bearer` ↔ `ADMIN_PLANE_KEY_HASH` e o token de convite.
- `hashPassword()` / `verifyPassword()` / `needsRehash()` — senha do admin no aceite e no login.
- `randomToken()` — token de convite (256 bits), guardado só como `sha256`.

Não é preciso `encryptSecret` no site (a chave de serviço do site é guardada **cifrada no consulmenos**;
o site guarda **só o hash**, e num **Worker secret**, nunca no D1).

---

## 3. Roteador `adminPlaneApi()` — despacho e verificação

**Ponto de dispatch (crítico).** Em `api()`, logo após a linha que despacha o `contaApi`
([index.ts:226](worker/index.ts:226)) e **antes** do `sameOrigin(request)` ([index.ts:227](worker/index.ts:227)):

```ts
if (path === '/api/admin-plane' || path.startsWith('/api/admin-plane/')) return adminPlaneApi(request, env);
```

Motivo: a chamada é **servidor-a-servidor**, sem `Origin` e sem `X-Site-Request`. Se cair no
`sameOrigin()` (linha 227, todo não-GET), **todo POST da admin-plane tomaria 403**. Tem de ser despachada
onde o `/api/conta*` já é — antes daquela linha e antes do `currentUser`. Os dois domínios de auth
(equipe por cookie, admin-plane por Bearer) **nunca se misturam**.

**`adminPlaneApi(request, env)` faz, antes de qualquer lógica (inclusive GET):**
1. **Kill switch:** se `env.ADMIN_PLANE_ENABLED !== 'true'` → `503` (a clínica pode cortar o canal
   unilateralmente). *Decisão: ligado por env var; ausente = desligado (fail-closed).*
2. **Autenticação:** ler `Authorization: Bearer <chave>`; `sha256(chave)` comparado em **tempo constante**
   (`constantTimeEqual`) contra `env.ADMIN_PLANE_KEY_HASH` **e** `env.ADMIN_PLANE_KEY_HASH_PREV` (janela de
   rotação, opcional). Sem match → `401`. **Sem cookie, sem CSRF** (máquina-a-máquina).
3. **Higiene de entrada:** nos não-GET, exigir `Content-Type: application/json` e teto de corpo (ex. 64 KiB);
   senão `415`/`413`.

**Endpoints (todos sob `/api/admin-plane/`, projeção mínima — nunca devolvem `password_hash` nem dado clínico):**

| Método + rota | Faz / devolve |
|---|---|
| `GET /health` | nº da última migração (schema), contagens (admins ativos, sessões vivas), resumo de política de hash (algo + menor nº de iterações), timestamp do último evento de auditoria, status das integrações (`connected`/`error`) **sem chaves**. |
| `GET /admins` | lista: `id`, `name`, `email`, `created_at`, `last_login_at`, algo+iterações+idade do hash, `disabled_at`, nº de sessões ativas. **Sem `password_hash`.** |
| `POST /admins` | cria **convite** `kind='create'` em `admin_invites` (token único, TTL curto); devolve `inviteUrl` **uma vez**. Grava `admin_plane.admin.invite` + notifica (§6). |
| `POST /admins/:id/reset` | cria **convite** `kind='reset'` para o `admin_id` (caso "senha perdida"); devolve `inviteUrl` uma vez. Não toca na senha direto. Invalida convite anterior do mesmo admin. |
| `POST /admins/:id/disable` | **soft-disable** (`disabled_at=now`) + apaga as `admin_sessions` e os links de nova senha pendentes do alvo. **Recusar desabilitar o último admin ativo** (defesa de disponibilidade; nesse caso o link dele continua valendo). Já desabilitado → `404`, mas a limpeza é refeita: conclui uma que falhou no meio e cancela um link pendente gerado depois. |
| `POST /admins/:id/enable` | limpa `disabled_at`. |
| `GET /sessions` | sessões admin vivas: `user_id`, `created_at`, `last_seen`, `ip`, `user_agent` (colunas novas da `0004`). |
| `GET /audit?since=<cursor>&limit=N` | projeção **redigida** do `access_log` (sync incremental; cursor por `created_at`,`id`; máx. 500). Ver redação abaixo. |

**Redação do `/audit` (minimização LGPD — o consulmenos não acumula PII de paciente):** para linhas com
`actor_type='patient'`, **remover** `actor_id`, `patient_user_id`, `remote_patient_id`, `resource_id`;
**transformar** `ip`→`sha256(ip)` e `user_agent`→família/truncado. Linhas `staff`/`system` vão com
`action`, `actor_id` (admin), `created_at`, `ip`-hash, `user_agent`; em `staff.access.*` o
`remote_patient_id` também sai. (Detém a enumeração por IP-hash sem revelar *quem* é o paciente.)

**Aceite:** `GET /health` com Bearer certo → `200` + JSON; Bearer errado/ausente → `401`; com
`ADMIN_PLANE_ENABLED` off → `503`; nenhuma rota devolve `password_hash` nem campo clínico.

---

## 4. Rotas públicas de aceite do convite de admin

Análogas ao convite de paciente (`index.ts:156`–`172`), **dentro do `api()`** (são GET/POST do próprio
site, com o `sameOrigin` valendo no POST, como no paciente):

- `GET /api/auth/invite?token=...` → valida (`token_hash`, não expirado) e devolve `{ name, kind }` para a
  tela; inválido → `404`/genérico.
- `POST /api/auth/invite/accept` → body `{ token, password }`. **Rate-limit** `admin-invite` 20/IP (padrão
  do `conta-invite`, `index.ts:165`). Resolve pelo **`kind`**:
  - `kind='create'` → **INSERT** novo `admin_users` (id, name, email, `password_hash`, `created_at`,
    `password_changed_at=now`). *(`email` é UNIQUE pela `0001` — por isso create e reset são caminhos
    distintos.)*
  - `kind='reset'` → **UPDATE** `admin_users` do `admin_id`: `password_hash`, `password_changed_at=now`,
    **`disabled_at=NULL`** (reativa), e **apaga as `admin_sessions`** dele (derruba sessões antigas).
    Só reativa se o link foi gerado **depois** da desativação (ato deliberado do operador): desabilitar
    vale mais que qualquer link anterior. Se os dois acontecem juntos: desativação gravada antes da troca
    da senha → `404`, nada muda; gravada depois → a senha já mudou, mas a conta fica desabilitada e a sessão
    não vale enquanto ela estiver assim. A comparação é em segundos inteiros.
  - Em ambos: consumir o convite (`DELETE`/marca usado) e **iniciar sessão** (`startSession`, cookie
    `__Host-admin_session` existente). Um convite novo para o mesmo admin **invalida** o anterior.

**Por que não reaproveitar o `setup`:** `/api/auth/setup` (`index.ts:234`) só funciona com `admin_users`
**vazio** (`INSERT ... WHERE NOT EXISTS`, `index.ts:242`) — não serve para "recuperar" quando já existe
admin. O convite é a rota de recuperação que faltava.

**Aceite:** convite `create` → novo admin loga; convite `reset` → senha nova vale, sessões antigas caem,
conta reativada; link gerado antes de desabilitar não vale mais; token é **uso único** e expira; `setup`
segue intacto. O `npm test` (`tests/admin-plane.test.ts`) cobre link × desabilitar, reativação, uso único e
última conta ativa; expiração, `setup` e queda das sessões antigas ainda não têm teste automático.

---

## 5. Login de admin — acréscimos **aditivos** (sem mudar o resultado de hoje)

No handler de login (`/api/auth/login`, SELECT em `index.ts:249`, rehash em `index.ts:253`) e no
`currentUser`/`startSession`:

- **Guarda de desabilitado (fail-safe de timing preservado):** no SELECT do login, acrescentar
  `AND disabled_at IS NULL`. Um admin desabilitado passa a cair no caminho de "usuário inexistente" do
  `verifyPassword` (hash dummy de custo igual) → **sem oráculo de tempo**.
- **`currentUser` (`index.ts:66`)** também exige `AND u.disabled_at IS NULL` (uma sessão viva de admin
  desabilitado deixa de valer — defesa em profundidade).
- **`last_login_at`:** preencher no login bem-sucedido.
- **`ip`/`user_agent`:** gravar no `startSession` (`INSERT INTO admin_sessions`, `index.ts:74`) usando os
  helpers `clientIp`/`userAgent` que já existem.
- **`password_changed_at`:** preencher no rehash oportunista (`index.ts:253`) e no aceite de convite.

Como `disabled_at` nasce `NULL`, o admin ativo de hoje **não percebe diferença**.

---

## 6. Novos eventos no `access_log` (fonte do monitoramento)

O `access_log` é aditivo por natureza (filosofia da `0003`). Acrescentar eventos — sem novas colunas:

- **Login de equipe:** `staff.login.success`, `staff.login.failure` (**e-mail mascarado**, nunca em claro),
  `staff.logout`. *(Hoje nenhum login de admin é registrado — o `login_attempts` só conta e é expurgado;
  por isso "logins falhos/contas paradas" dependem destes eventos — desenho §6.1.)*
- **Ações vindas do console:** `admin_plane.admin.invite` / `.reset` / `.disable` / `.enable`, gravados
  pelo próprio site quando o consulmenos age.

**Notificação à clínica (§4.4 do desenho):** cada ação de console deveria **avisar os admins existentes**.
Isso depende de um canal de envio — **pergunta aberta #8** (ver §11). *Decisão de Fase 0:* o **evento de
auditoria é obrigatório** e entra agora; a **notificação** fica atrás de um helper `notifyAdmins()` que,
se não houver canal configurado, só registra a intenção (TODO), sem bloquear a Fase 0.

**Aceite:** após login, invite e disable, os eventos aparecem no `access_log`; e-mail mascarado em
`staff.login.failure`; `/api/settings/auditoria` (admin) segue funcionando.

---

## 7. Env, secrets e `wrangler.jsonc`

- **`ADMIN_PLANE_KEY_HASH`** (Worker **secret**): `sha256` da chave de serviço gerada **pelo consulmenos**.
  Instalado **fora de banda** por `wrangler secret put` na conta da clínica — **nunca no D1**, nunca em
  `wrangler.jsonc`.
- **`ADMIN_PLANE_KEY_HASH_PREV`** (secret, opcional): janela de sobreposição na rotação.
- **`ADMIN_PLANE_ENABLED`** (var em `wrangler.jsonc`, `"true"`/ausente): kill switch. *Começar desligado até
  o consulmenos existir e a chave estar instalada.*
- **Sem Cron novo na Fase 0.** O Cron de *pull* é do consulmenos (Fase 2); o `scheduled`/`purgeExpired`
  existente (`index.ts:373`) não muda.
- Tipar as três em `interface Env`.

---

## 8. Testes e verificação (antes de publicar)

- `npm run lint` e `npm run build` **limpos** (barreira 4).
- **Regressão das barreiras invioláveis** — conferir que seguem valendo (barreira 2): sessão/dono no
  `/admin`, escopo por `integration_id` no `consulFetch`, id do paciente pela sessão, reconferência de
  `patient_id` em `/receitas/:id`. A Fase 0 não toca nesses pontos — confirmar no diff.
- **Fluxos preservados:** `setup` (com `admin_users` vazio), login do admin atual, `/conta` ponta a ponta,
  conector Consul+ — todos inalterados.
- **Admin-plane:** `health`/`admins`/`audit` com Bearer certo/errado/ausente e com kill switch on/off;
  `create`→novo admin; `reset`→recuperação + queda de sessões; `disable`→recusa no último admin; projeção
  sem `password_hash`; redação do `/audit` para linhas de paciente.
- Testar com **dados de teste** (sem copiar cadastros reais).

---

## 9. Ordem de implementação sugerida (1 PR)

1. `0004_admin_plane.sql` + tipos `Env`. 2. `adminPlaneApi()` + dispatch (§3). 3. Convite admin (§4).
4. Ajustes de login (§5). 5. Eventos de auditoria + `notifyAdmins()` stub (§6). 6. Lint/build/testes (§8).
7. **PR para `main`** com resumo e checklist das barreiras. Atualizar `docs/seguranca-portal.md` com a
seção admin-plane.

---

## 10. Publicação (passo final — **gated**, fora do fluxo normal)

**Só no TERMINAL DO APP, só com "pode publicar" explícito do usuário** (OAuth/TTY; conta
`patriciapereiracarvalhokids@gmail.com`, account `7b09fe212e823ce7786f3e0ad3dcb830`; conferir
`npx wrangler whoami` antes). Ordem:

```bash
npx wrangler d1 migrations apply site-patricia-carvalho --remote   # aplica a 0004
npx wrangler secret put ADMIN_PLANE_KEY_HASH                        # fora de banda; valor vem do consulmenos
npm run deploy                                                      # vite build && wrangler deploy
```

`ADMIN_PLANE_ENABLED` só vai a `"true"` quando o consulmenos existir e a chave estiver instalada. Sem o
"pode publicar", a Fase 0 fica **pronta em PR, sem deploy**.

---

## 11. Fronteiras e pergunta aberta

**Fora do escopo da Fase 0** (é Fase 1+ do consulmenos, outro repositório/conta): o console em si,
Cloudflare Access, MFA/TOTP, operadores e 4 olhos, Cron de *pull*, espelhos (`site_metrics` etc.),
alertas, Ed25519. A Fase 0 só **habilita** o site a ser gerenciado.

**Única pergunta que afeta a Fase 0 — #8 (notificação):** por qual canal o site avisa os admins de uma
ação vinda do console? Há envio de e-mail no site hoje? *Encaminhamento:* não bloqueia — o evento de
auditoria entra já; a notificação fica num `notifyAdmins()` que liga quando o canal existir.

*Demais perguntas do desenho (§9) são do console e não travam a Fase 0. Migração `0004` livre e ponto de
dispatch confirmados contra o código atual.*
