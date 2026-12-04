# PhishForge

![Go](https://img.shields.io/badge/Go-1.26.0-00ADD8?logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![React](https://img.shields.io/badge/React-18.3-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-5.6-3178C6?logo=typescript&logoColor=white)
![OpenAPI](https://img.shields.io/badge/OpenAPI-0.25.0-6BA539?logo=openapiinitiative&logoColor=white)
![License](https://img.shields.io/badge/License-Propriet%C3%A1ria-red)

**Plataforma self-hosted de simulação de phishing (com AiTM) para equipes de segurança autorizadas.**
Executa campanhas multi-vetor completas — e-mail, SMS, QR Code e proxy de AiTM (Agent-in-the-Middle)
— contra organizações que autorizaram formalmente o teste: gestão de alvos, aprovação de mensagens,
entrega por SMTP / Microsoft Graph / Gmail, rastreamento de aberturas e cliques, captura de credenciais
e de sessão, e relatórios de funil com KPIs.

> **⚠️ Uso autorizado exclusivamente.** O PhishForge destina-se à simulação de phishing contra
> organizações que concederam autorização por escrito (a própria organização, ou um cliente sob um
> contrato de engagement assinado). A responsabilidade por operar a ferramenta de forma legal e
> dentro do escopo autorizado é do operador. O modelo de segurança da própria plataforma está
> documentado em [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Sumário

1. [Visão geral](#visão-geral)
2. [Arquitetura](#arquitetura)
3. [Tecnologias e versões](#tecnologias-e-versões)
4. [Módulos entregues](#módulos-entregues)
5. [Guia rápido (desenvolvimento)](#guia-rápido-desenvolvimento)
6. [Implantação em produção](#implantação-em-produção)
7. [Configuração](#configuração)
8. [Segurança do modelo](#segurança-do-modelo)
9. [API](#api)
10. [Testes e CI](#testes-e-ci)
11. [Estrutura do repositório](#estrutura-do-repositório)
12. [Estado do projeto](#estado-do-projeto)
13. [Documentação](#documentação)
14. [Licença](#licença)

---

## Visão geral

O PhishForge cobre o ciclo de vida completo de uma campanha de simulação de phishing:

| Capacidade | Descrição |
| --- | --- |
| **Multi-tenant** | Cada registro pertence a um tenant; o isolamento é aplicado nas consultas a partir do principal autenticado — nunca por parâmetro de URL. |
| **RBAC** | Papéis `admin` / `operator` / `viewer`, aplicados por rota. Neste modelo interno, `admin` tem visão cruzada entre tenants (supervisão de plataforma). |
| **Envio com aprovação obrigatória** | Templates (e rascunhos gerados por LLM) precisam passar pela fila de aprovação antes de uma campanha enviar; a API recusa envios sem aprovação. Nada é enviado automaticamente — o output do LLM é sempre rascunho. |
| **Rastreamento** | Links de clique, pixels de abertura e QR Codes com tokens de caminho não-adivinháveis por destinatário; máquina de estados da vítima: `sent → delivered → opened → clicked → creds → session_hijacked → post_exploitation`. |
| **AiTM (proxy reverso próprio)** | Motor de proxy supervisionado (subprocessos `cmd/engineproxy`) com renderização de clones, phishlets compatíveis com o schema YAML do Evilginx 3.x, capture vault criptografado de cookies/credenciais e front HTTPS público com ACME DNS-01. Recarga de perfil "quente" acionada pelo operador (ADR-0001). |
| **Relatórios** | Agregação de KPIs, dashboards, exportação CSV + PDF executivo por campanha e por tenant. |
| **LLM local (Ollama)** | Geração de rascunhos de mensagem com modelo local (nunca API de nuvem), pipeline `gerar → rascunho → aprovar → promover`, biblioteca de prompt templates com variáveis declaradas estritas. |
| **OSINT** | Microserviço Python para reconhecimento de subdomínios, geração de domínios lookalike, verificação RDAP e reputação VirusTotal, integrado ao orquestrador Go. |
| **Auditoria** | Toda ação mutante do operador grava um evento append-only em `audit_log` — incluindo exportações de cofre e recargas de proxy. |

## Arquitetura

```
            ┌────────────┐   X-API-Key    ┌──────────────┐
  operador ─┤ web console ├───────────────┤   Go API     ├──── PostgreSQL 16
 (browser)  │ React/Vite  │   /api/v1/*    │  (cmd/api)   ├──── Redis (Asynq)
            └────────────┘                 └───┬───┬──────┘
                                               │   │
                   ┌───────────────────────────┘   └──────────────┐
                   │ Tarefa Asynq                                  │ HTTP
            ┌──────┴───────┐                                ┌──────┴───────┐
            │ worker       │  SMTP / Graph / Gmail           │ serviço      │
            │ (cmd/worker) ├──────────────────► provedores   │ OSINT        │
            │ delivery +   │                                 │ (FastAPI)    │
            │ bounce IMAP  │                                 └──────────────┘
            └──────────────┘
            subprocessos de engine (cmd/engineproxy) são supervisionados pela API e
            POSTam eventos capturados de volta com um bearer token por execução.
```

Componentes:

- **`cmd/api`** — API HTTP (biblioteca `chi`), autenticação por API key, RBAC, audit log.
- **`cmd/worker`** — consumidor Asynq: entrega de mensagens (SMTP/Graph/Gmail), ingestão e
  processamento de bounces (parse NDR + poller IMAP configurável), purga de retenção do cofre.
- **`cmd/engineproxy`** — subprocesso de proxy AiTM por instância: reverse proxy com renderização
  de phishlet, reescrita de links, captura de formulários/tokens/sessões; eventos voltam à API.
- **`web/`** — console do operador (React + TypeScript + Vite + Tailwind), servido por Caddy em produção.
- **`services/osint-py/`** — microserviço FastAPI de OSINT.
- **`deploy/`** — stacks Docker Compose de desenvolvimento e produção.

## Tecnologias e versões

| Camada | Tecnologia | Versão | Papel |
| --- | --- | --- | --- |
| Backend | Go | **1.26.0** | API orquestradora (`cmd/api`) e worker (`cmd/worker`) |
| Banco de dados | PostgreSQL | **16** (imagem `postgres:16-alpine`) | Persistência, isolamento por tenant, advisory locks |
| Filas | Redis + Asynq | **Redis 7** (`redis:7-alpine`) | Tarefas assíncronas (entrega, bounces, purga) |
| Frontend | React + TypeScript | **React 18.3.1 / TS 5.6.3** | Console do operador (SPA) |
| Build frontend | Vite + Tailwind CSS | **Vite 5.4.11 / Tailwind 3.4.17** | Build tsc-gated + estilos |
| LLM | Ollama (API compatível OpenAI) | modelo configurável (ex.: `llama3.1:8b`) | Geração de rascunhos 100% local |
| OSINT | Python + FastAPI | **Python 3.12 / FastAPI 0.115.x** (`pydantic` 2.9+, `httpx` 0.27+) | Reconhecimento e geração de candidatos |
| Proxy edge (produção) | Caddy | **2** (`caddy:2-alpine`) | TLS automático, roteamento `/api/v1/*`, `/t/*`, `/px/*` |
| Migrações | golang-migrate | **v4.18.1** | Migrações SQL versionadas (head atual: `0025`) |
| Contrato de API | OpenAPI 3 | **0.25.0** | Spec-first em `docs/API_SPEC/openapi.yaml` (~80 endpoints) |
| Empacotamento | Docker Compose | — | Dev (`deploy/docker-compose.yml`) e produção (`deploy/docker-compose.prod.yml`) |

## Módulos entregues

| Módulo | Status | Escopo |
| --- | --- | --- |
| M1 Núcleo orquestrador | ✅ | API chi, schema Postgres, RBAC, API keys, audit log append-only |
| M2 Gestão de alvos | ✅ | Contatos, grupos, importação em massa com supressão, isolamento por tenant |
| M3 Motor de entrega | ✅ | SMTP / Microsoft Graph / Gmail com approval gate, worker Asynq, ingestão de bounces NDR + poller IMAP configurável |
| M4 Launch & rastreamento | ✅ | Snapshot de destinatários com tokens de caminho não-adivinháveis, tracking público `/t` e `/px`, máquina de estados da vítima |
| M5 Integração AiTM | ✅ | Subprocessos de engine supervisionados, reverse proxy com renderização de phishlet, capture vault, front HTTPS público |
| M6 Serviço LLM | ✅ | Cliente Ollama, pipeline gerar→rascunho→aprovar→promover, biblioteca de prompt templates com validação estrita de variáveis |
| M7 OSINT | ◐ | Serviço FastAPI (subdomínios, lookalikes, RDAP, VirusTotal) integrado ao orquestrador (`/osint/*`); coleta via `amass` fica como evolução |
| M8 Dashboard & relatórios | ✅ | KPIs, gráficos, exportação CSV + PDF executivo, console cross-tenant para admin de plataforma; clientes + engagements, inventário de domínios com verificação TXT e diagnósticos DNS/TLS |
| M9 Canais secundários | ◐ | M9a SMS (Twilio) e M9b QR/quishing entregues; M9c (Teams/Slack/WhatsApp) e M9d (MFA-fatigue) cortados para o backlog |
| M10 Proxy reverso v2 | ✅ | Adapter de engine + health; application profiles (validador, CRUD, checksum) — phishlets com schema v2 |
| M12 Núcleo paridade Evilginx | ✅ | Capture vault (AES-256-GCM, export Netscape auditado, purga de retenção), phishlet schema v2 (`sub_filters`, `token_capture`, multi-host), front HTTPS público + ACME DNS-01 |
| M13 Camada PaaS de produção | ✅ | Stack de produção com Caddy + TLS automático, automação de provisionamento e DNS, quotas por tenant, backup/restore drill |
| M14 Productização | ✅ | Varredura de dívidas (M14a), rotas de tracking em host de proxy + `PUBLIC_LINK_HOST` (M14b), recarga quente de perfil do proxy AiTM (M14c), UI do operador para perfis/proxy/sessões (M14d), limpeza final de documentação (M14e) |

## Guia rápido (desenvolvimento)

Pré-requisitos: **Go 1.26**, **Docker**, **Node 20+** e a CLI
[golang-migrate](https://github.com/golang-migrate/migrate).

```sh
# 1. Configuração: copie o exemplo e preencha os valores obrigatórios.
cp .env.example .env
#   - DATABASE_URL (o padrão do compose funciona de imediato)
#   - ARTIFACT_ENC_KEY: openssl rand -hex 32

# 2. Suba Postgres + Redis (deploy/docker-compose.yml).
make dev-up

# 3. Aplique as migrações.
make migrate

# 4. Crie tenant + usuário admin + API key (imprime o token pf_... uma única vez).
make seed
#   ou: go run ./cmd/devtools/seed -tenant "Acme" -email you@acme.test -role admin

# 5. Rode a API e o worker (shells separados).
go run ./cmd/api
go run ./cmd/worker

# 6. Rode o console web e entre com a chave semeada.
cd web && npm install && npm run dev   # http://localhost:5173 (proxia /api/v1 -> :8080)
```

Cole o token `pf_<keyID>.<secret>` do passo 4 na tela de chave do console.

> **No Windows (PowerShell):** se `make` não estiver instalado, os alvos equivalem a
> `docker compose -f deploy\docker-compose.yml up -d postgres redis`,
> `.\migrate.exe -path migrations -database "<DATABASE_URL>" up` (a CLI está no raiz do repositório)
> e `go run .\cmd\devtools\seed ...`. Como a API lê a configuração apenas de variáveis de ambiente,
> carregue o `.env` no processo antes de rodar `go run` (o VS Code com terminal PowerShell é o
> fluxo recomendado).

O microserviço de OSINT é opcional e sobe à parte:

```sh
docker compose -f deploy/docker-compose.yml --profile osint up -d   # 127.0.0.1:8099
```

Para produção, veja [`deploy/README.md`](deploy/README.md).

## Implantação em produção

A stack de produção (`deploy/docker-compose.prod.yml`) foi desenhada para um VPS por campanha:

- **Caddy 2** como edge com HTTPS automático — roteia `/api/v1/*`, `/t/*` e `/px/*` para a API e
  serve o console estático com fallback SPA.
- **Runner one-shot de migrações** executado antes de `api`/`worker` a cada `up`.
- **Sidecar de backup** (`postgres:16-alpine`): `pg_dump -Fc` agendado (`PF_BACKUP_INTERVAL`),
  retenção (`PF_BACKUP_KEEP`), modo one-shot para o backup obrigatório pré-upgrade; drill de restore
  automatizado (`deploy/restore.sh`).
- **Exposição do proxy AiTM**: front SNI com TLS, publicação configurável (`AITMPROXY_FRONT_PUBLISH`,
  padrão loopback:8443), certificados via ACME DNS-01 (Cloudflare).

Procedimento completo de upgrade e rollback por versão: [`docs/UPGRADES.md`](docs/UPGRADES.md).

## Configuração

A API e o worker leem a configuração do ambiente
([`internal/config/config.go`](internal/config/config.go)). `DATABASE_URL` é o único requisito para
subir; integrações opcionais degradam graciosamente (endpoints retornam `503` sem config).

| Variável | Obrigatória | Descrição |
| --- | --- | --- |
| `DATABASE_URL` | ✅ | DSN PostgreSQL (padrão do compose: `postgres://phishforge:devpass@localhost:5432/phishforge?sslmode=disable`) |
| `ARTIFACT_ENC_KEY` | ✅ em produção | Chave AES-256-GCM que sela segredos e o capture vault **por tenant** |
| `REDIS_ADDR` | — | Endereço do Redis (padrão do compose) |
| `API_ADDR` | — | Endereço de escuta da API (padrão `:8080`) |
| `BASE_URL` | ✅ | Origem usada para construir os links das vítimas em dev |
| `PUBLIC_LINK_HOST` | — | (M14b) Origem opcional para os links das vítimas em produção (ex.: `https://links.exemplo.com`); os callbacks do motor permanecem no `BASE_URL` |
| `LLM_BASE_URL` / `LLM_MODEL` / `LLM_TIMEOUT` | — | Host Ollama (ex.: `http://192.168.2.164:11434`); vazio desabilita `/llm/generate` com `503` |
| `SMTP_*` / `MSGRAPH_*` | — | Credenciais dos canais de entrega (não configurado ⇒ canal indisponível, sem quebrar a API) |
| `OSINT_TOKEN` / `VT_API_KEY` | — | Chaves do microserviço OSINT (VirusTotal opcional) |
| `AITMPROXY_FRONT_PUBLISH` | — | Publicação do front TLS do proxy AiTM (padrão loopback:8443) |
| `PF_QUOTAS_ENFORCE` | — | (M13d) `false` por padrão — quotas operam em modo report-only |
| `PF_BACKUP_*` | — | (M13e) Intervalo, retenção e modo one-shot do sidecar de backup |
| `VAULT_PURGE_*` | — | (M12) Retenção/purga automática do capture vault |

## Segurança do modelo

- **Isolamento por tenant em todas as consultas** — o escopo vem do principal autenticado, nunca de
  parâmetros.
- **RBAC por rota** (`admin` / `operator` / `viewer`) com proteções contra auto-bloqueio
  (último admin, última operator key).
- **Approval gate universal** — nenhum template, rascunho de LLM ou campanha envia sem aprovação
  humana explícita; o output do LLM nunca é executado nem enviado automaticamente.
- **Criptografia em repouso** — credenciais SMTP/API e payloads do capture vault selados com
  AES-256-GCM por tenant (`ARTIFACT_ENC_KEY`); plaintext exibido uma única vez na criação.
- **Auditoria append-only** — toda ação mutante do operador (incluindo exportações do cofre e
  recargas de proxy) gera evento em `audit_log`.
- **Política de captura por tenant** — padrão `capture_only` (descarta senhas, mantém o evento);
  retenção do cofre com purga automática em lotes e auditoria por linha.
- **OPSEC de campanha** — fingerprints configuráveis (UA, TLS, headers), tokens de caminho em vez de
  `?rid=`, isolamento de infraestrutura por campanha, política de queima de domínio.

Análise de ameaças da plataforma: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## API

- **Contrato OpenAPI-first**: [`docs/API_SPEC/openapi.yaml`](docs/API_SPEC/openapi.yaml) — versão
  **0.25.0**, ~80 endpoints sob `/api/v1/*`.
- Autenticação por API key (`X-API-Key`), erros em `application/problem+json` (RFC 7807).
- Endpoints cobrem: tenants, campanhas (incl. proxy AiTM start/stop/status/reload, sessões e
  exportação Netscape auditada), contatos, templates, sending profiles, application profiles
  (phishlets, importação YAML), aprovações, engaments/domínios/candidatos, OSINT, LLM, quotas,
  engines, usuários e API keys.

## Testes e CI

```sh
go build ./...              # compila tudo
go vet ./...                # análise estática
go test ./internal/... -count=1   # testes unitários
gofmt -l .                  # formatação (deve imprimir nada)

# Suíte de integração (Postgres real; cria bancos descartáveis a partir da URL de manutenção):
TEST_DATABASE_URL="postgres://phishforge:devpass@localhost:5432/postgres?sslmode=disable" \
  go test ./test/integration -count=1
```

Pipeline de CI: [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Estrutura do repositório

```
├── cmd/
│   ├── api/              # API HTTP principal
│   ├── worker/           # Worker Asynq (delivery, bounces, purga)
│   ├── engineproxy/      # Subprocesso do proxy AiTM
│   └── devtools/seed/    # Bootstrap de tenant/admin/API key
├── internal/             # Domínios Go (campaign, delivery, aitmproxy, capturevault, …)
├── web/                  # Console do operador (React + TS + Vite + Tailwind)
├── services/osint-py/    # Microserviço OSINT (FastAPI)
├── migrations/           # Migrações SQL golang-migrate (head: 0025)
├── deploy/               # Compose dev/prod, Caddy, backup/restore, README de operações
├── docs/                 # ADRs, spec OpenAPI, threat model, schema de phishlets, upgrades
└── test/integration/     # Suíte de integração (Postgres real)
```

## Estado do projeto

**Roadmap M1–M14 concluído** (dezembro/2026). A camada de produto está fechada com a UI do operador
para perfis/phishlets, painel do proxy AiTM e visualizador de sessões (M14d). Itens deliberadamente
fora de escopo — documentados como verdicts em [`CLAUDE.md`](CLAUDE.md) — incluem smoke tests de
Gmail/IMAP contra o serviço real (operação), os vetores M9c/M9d (backlog) e DNS-01 via Cloudflare
como único provedor de ACME implementado.

## Documentação

| Documento | Conteúdo |
| --- | --- |
| [`CLAUDE.md`](CLAUDE.md) | Estado detalhado do projeto, stack, decisões e histórico de milestones |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Componentes, fluxo de dados, modelo de dados e fronteira de captura |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Modelo de segurança e requisitos do operador |
| [`docs/API_SPEC/openapi.yaml`](docs/API_SPEC/openapi.yaml) | Contrato completo da API (0.25.0) |
| [`docs/PHISHLET_SCHEMA.md`](docs/PHISHLET_SCHEMA.md) + [`docs/PROFILES/`](docs/PROFILES) | Schema dos phishlets (v2) e profiles de aplicação |
| [`docs/UPGRADES.md`](docs/UPGRADES.md) | Procedimento de upgrade, rollback e notas por versão |
| [`docs/OSINT.md`](docs/OSINT.md) | Operação do microserviço OSINT |
| [`docs/ADR.md`](docs/ADR.md) | Registro de decisões de arquitetura (ADRs 0001–0006) |
| [`deploy/README.md`](deploy/README.md) | Operações de produção (topologia, TLS, backup, limitações conhecidas) |

## Licença

**Proprietária e confidencial** — Copyright © 2026 Access Security. Todos os direitos reservados.
Distribuição interna restrita; consulte o arquivo [`LICENSE`](LICENSE).
