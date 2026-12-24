# SECURITY_RULES.md — Playbook de Cibersegurança e Conformidade (UE)

> Este ficheiro define os requisitos não negociáveis de segurança, privacidade e qualidade de código para todas as 8 etapas deste projeto. Nenhuma etapa pode ser dada como concluída sem passar no respetivo **Security Gate (Semi-Check)**.

---

## 1. Enquadramento Legal & Normativo (União Europeia)

Este software destina-se à operação comercial em Portugal, Espanha e União Europeia, devendo respeitar desde o desenho (*Security & Privacy by Design*):
- **RGPD (Regulamento (UE) 2016/679) / Lei n.º 58/2019 (PT) / LOPDGDD (ES):** Minimização de dados, isolamento estrito entre clientes (*tenants*), encriptação em trânsito e em repouso, e direito ao apagamento.
- **Diretiva NIS2 (Decreto-Lei n.º 125/2025 em PT):** Autenticação multifator (MFA), gestão de vulnerabilidades na cadeia de abastecimento, registos de auditoria imutáveis e capacidade de resposta rápida a incidentes.
- **Cyber Resilience Act (CRA):** Ausência de credenciais por defeito, gestão de dependências com geração de SBOM (*Software Bill of Materials*) e política de correção rápida de vulnerabilidades.
- **Referência Técnica:** OWASP ASVS (Application Security Verification Standard) v4.0+.

---

## 2. Regras Globais (Obrigatórias em Todas as Etapas)

1. **Zero Segredos Hardcoded (Zero-Leak):**
   - É estritamente proibido incluir chaves de API, segredos JWT, palavras-passe, tokens de registo ou strings de ligação no código-fonte.
   - Utilizar exclusivamente variáveis de ambiente carregadas a partir de `.env` (obrigatoriamente listado no `.gitignore`), fornecendo apenas um ficheiro `.env.example` com valores fictícios.
2. **Princípio do Menor Privilégio (Least Privilege):**
   - Nenhum serviço de aplicação web ou API deve correr como `root` ou `SYSTEM`.
   - Apenas o serviço de execução do agente no endpoint opera com privilégios elevados estritamente necessários para instalar atualizações e gerir regras de firewall.
3. **Supply Chain & Dependências Limpas (CRA):**
   - Fixar versões exatas das bibliotecas (`package.json`, `requirements.txt`, `go.mod`).
   - Antes de fechar qualquer etapa, executar auditoria de vulnerabilidades nas dependências (`npm audit`, `pip-audit`, `govulncheck`).
4. **Soberania de Dados:**
   - Não integrar serviços de telemetria, analytics ou APIs de terceiros que enviem identificadores de clientes, nomes de máquinas ou endereços IP internos para fora da infraestrutura controlada na UE.

---

## 3. Regras Específicas por Etapa & Security Gates

### Etapa 1 — Frontend & Dashboard Executivo (React + Vite + Tailwind CSS)
- **Anti-XSS (Cross-Site Scripting):**
  - Proibido o uso de `dangerouslySetInnerHTML`, `eval()`, `innerHTML` ou construção dinâmica de HTML.
  - Todos os dados externos (nomes de computadores, descrições de CVEs, logs de eventos) devem ser renderizados estritamente como texto escapado pelo React.
- **Zero Exposição no Cliente:**
  - Nenhuma variável exposta ao bundle (`VITE_*`) pode conter chaves privadas, tokens administrativos ou segredos de assinatura.
- **Cabeçalhos de Segurança HTTP (Security Headers):**
  - Configurar desde a base (em `vite.config.ts` e no servidor web/proxy):
    - `X-Content-Type-Options: nosniff`
    - `X-Frame-Options: DENY`
    - `Referrer-Policy: strict-origin-when-cross-origin`
    - `Content-Security-Policy` (CSP) restritiva (sem `unsafe-inline` para scripts).
- **Links Externos Seguros:**
  - Links para referências externas (ex.: NVD, CISA KEV) devem validar o protocolo `https://` e incluir `rel="noopener noreferrer"`.

**Security Gate #1 (Semi-Check):**
```bash
npm audit --audit-level=high
npx semgrep --config "p/react" --config "p/security-audit" src/
```

---

### Etapa 2 — Backend Core & Multi-Tenancy (FastAPI + SQLite/PostgreSQL)
- **Isolamento Estrito de Tenant (Prevenção de IDOR — OWASP A01):**
  - Toda e qualquer operação de leitura, escrita ou eliminação na base de dados **tem de filtrar obrigatoriamente** pelo `tenant_id` extraído do token JWT autenticado.
  - Nunca confiar apenas no ID do recurso passado na URL ou no corpo do pedido.
- **Autenticação Forte & MFA (Requisito NIS2):**
  - Palavras-passe armazenadas exclusivamente com **Argon2id** ou **Bcrypt** (custo mínimo 12).
  - Access Tokens JWT com tempo de vida curto (15 a 30 minutos) e Refresh Tokens protegidos em cookies `HttpOnly`, `Secure` e `SameSite=Strict`.
  - Suporte nativo a **MFA/2FA (TOTP)** obrigatório para contas com perfil de administrador ou operador MSP.
- **Validação Estrita de Inputs:**
  - Todos os payloads de entrada devem ser validados através de esquemas **Pydantic v2** com tipos estritos, limites máximos de caracteres e expressões regulares.
  - Proteção contra Brute-Force nos endpoints de login e registo (*Rate Limiting*).

**Security Gate #2 (Semi-Check):**
```bash
pip-audit
bandit -r app/ -ll
npx semgrep --config "p/python" --config "p/fastapi" app/
```

---

### Etapas 3, 4 e 5 — Agente Leve Endpoint (Go / Golang)
- **Comunicação Outbound-Only & TLS Estrito:**
  - O agente funciona exclusivamente em modo *Pull* (ligações HTTPS de saída para a API central). Nunca abre portas de escuta na rede do cliente.
  - Proibido desativar a verificação de certificados TLS (`InsecureSkipVerify: true` é proibido em produção). Exigir TLS 1.2 ou 1.3.
- **Enrollment Único & Identidade por Máquina:**
  - O token de instalação (*Enrollment Token*) deve ter validade temporal curta e expirar após o registo.
  - Cada endpoint recebe uma credencial própria única, armazenada na base de dados central apenas sob a forma de hash **SHA-256**.
- **Proibição de Shell Livre (Anti-RCE Crítico):**
  - O agente **nunca** deve aceitar nem executar comandos shell arbitrários enviados pela API.
  - O agente aceita apenas ações estruturadas numa *allowlist* fechada (ex.: `update_os`, `update_package`, `isolate_host`, `release_host`) assinadas criptograficamente com **HMAC-SHA256**.
  - Os identificadores de pacotes (`winget` / `apt` / `dnf`) têm de passar por validação regex estrita (`^[a-zA-Z0-9._-]+$`) antes de serem passados à execução sem shell (`exec.Command` direto, nunca `sh -c` ou `cmd /c`).
- **Separação de Privilégios nos Reinícios (Etapa 5):**
  - O serviço de patching corre como `SYSTEM`/`root`, mas a notificação visual ao utilizador final corre estritamente no contexto da sessão do utilizador sem privilégios administrativos.

**Security Gate #3–5 (Semi-Check):**
```bash
govulncheck ./...
gosec ./...
```

---

### Etapas 6 e 7 — Resposta Rápida, Auditoria Imutável & Conformidade RGPD/NIS2
- **Fail-Safe de Isolamento de Rede (Etapa 6):**
  - Ao ativar o modo de contenção (`netsh advfirewall` no Windows / `nftables` no Linux), o agente tem de garantir **antes de aplicar o bloqueio geral** uma regra explícita de permissão (*allow*) para o IP/domínio do servidor central de gestão, impedindo que a máquina fique inacessível remotamente.
- **Logs de Auditoria Imutáveis (Etapa 7 — NIS2):**
  - Todas as ações críticas (aprovação de patches, execução de atualizações, isolamento de hosts, criação/remoção de utilizadores) devem ser gravadas numa tabela *append-only* com timestamp UTC, `user_id`, `tenant_id`, IP de origem e resultado.
  - Não devem existir endpoints na API para editar ou apagar registos de auditoria.
- **Direito ao Apagamento (Etapa 7 — RGPD):**
  - Implementar procedimento administrativo auditado para eliminação completa e irreversível de todos os endpoints, inventários e dados associados a um `tenant_id` após encerramento de contrato.

**Security Gate #6–7 (Semi-Check):**
- Teste prático de isolamento e recuperação em ambiente de laboratório isolado (VM/contentor).
- Verificação de integridade dos logs de auditoria e teste de eliminação de tenant.

---

### Etapa 8 — Empacotamento Open-Source, SBOM & Hardening de Produção
- **Geração de SBOM (Cyber Resilience Act):**
  - Gerar automaticamente o ficheiro `sbom.json` (formato CycloneDX ou SPDX) cobrindo Frontend, Backend e Agente Go antes de cada *release*.
- **Política de Divulgação de Vulnerabilidades:**
  - Incluir ficheiro `SECURITY.md` na raiz do repositório com canal de contacto para reporte responsável e SLA de correção.
- **Hardening de Infraestrutura:**
  - Servidor central exposto apenas via Reverse Proxy HTTPS (Caddy/Nginx) com TLS moderno, cabeçalhos de segurança ativos e backups encriptados da base de dados alojados na UE.

---

## 4. Checklist Rápido Antes de Cada Commit

- [ ] Nenhum ficheiro `.env`, chave privada (`.pem`, `.key`) ou base de dados local (`.db`, `.sqlite`) está incluído no `git status`.
- [ ] Não existem dados reais de clientes ou IPs públicos/privados reais nos ficheiros de exemplo ou testes.
- [ ] Todos os novos endpoints da API validam o `tenant_id` do utilizador autenticado.
- [ ] Os comandos de auditoria (`semgrep`, `npm audit`, `bandit`, `gosec`) passaram sem alertas críticos ou altos.