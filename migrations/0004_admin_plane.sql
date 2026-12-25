-- Fase 0 da camada admin-plane (consulmenos). Migração ADITIVA: só cria tabela nova
-- e adiciona colunas nulas. Não altera linhas existentes nem mexe em 0001/0002/0003.
-- ORDEM OBRIGATÓRIA: aplicar esta migração ANTES do deploy do Worker que lê as colunas
-- novas (disabled_at no login/currentUser; ip/user_agent no startSession). Fora de ordem,
-- as queries lançam "no such column" e todo login admin cai em 503 (vide incidente do PBKDF2).

-- Convites de admin originados pelo consulmenos (NÃO usam ADMIN_SETUP_TOKEN).
CREATE TABLE admin_invites (
  token_hash TEXT PRIMARY KEY NOT NULL,
  kind TEXT NOT NULL,                          -- 'create' (admin novo) | 'reset' (senha perdida)
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  admin_id TEXT,                               -- admin_users.id, preenchido quando kind='reset'
  origin TEXT NOT NULL DEFAULT 'console',
  created_by TEXT,                             -- id do operador (opaco para o site)
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

-- Colunas aditivas (nulas) para saúde/monitoramento e soft-disable. NÃO alteram linhas existentes.
ALTER TABLE admin_users    ADD COLUMN disabled_at INTEGER;          -- soft-disable (NULL = ativo)
ALTER TABLE admin_users    ADD COLUMN last_login_at INTEGER;        -- preenchido no login
ALTER TABLE admin_users    ADD COLUMN password_changed_at INTEGER;  -- preenchido no set/rehash
ALTER TABLE admin_sessions ADD COLUMN ip TEXT;
ALTER TABLE admin_sessions ADD COLUMN user_agent TEXT;
