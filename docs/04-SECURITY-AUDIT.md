# 04 — Parecer de Segurança de Aplicações e Conformidade (Fase V — Panoptes)

- **Auditor:** `@AppSec-Compliance`
- **Projeto:** Panoptes Inspector (Extensão Manifest V3 — Chrome / Brave / Edge)
- **Diretório auditado:** `/home/bruno/OpenBotDocker/panoptes` *(modo estritamente somente leitura em `src/**`, `manifest.json`, `package.json` e configs de build)*
- **Documentos de referência:** `CONTEXTO-PROJETO.md`, `docs/01-CATALOGO-PRESETS-RECON.md`, `docs/02-ARQUITETURA-FASE5.md`
- **Data da auditoria inicial (Onda 3):** 2026-12-29 *(veredito inicial: `COM RESSALVAS`)*
- **Data da revalidação pós-Onda 4 (Fechamento Fase V):** 2026-12-29
- **Veredito Final Atualizado:** **`APROVADO`**

---

## 1. Resumo Executivo (Pós-Onda 4)

A revalidação somente leitura pós-Onda 4 confirmou o **fechamento efetivo de todos os achados de segurança e QA priorizados** da Onda 3 (`APPSEC-01` `HIGH`, `APPSEC-02` a `APPSEC-05` `MED`, `QA-01` `MED`, `QA-03`, `QA-05` e `APPSEC-06` a `APPSEC-08` `LOW`), mantendo `manifest.json` intacto (**0 novas permissões**), zero vetores de XSS/injeção de código ou *shell injection*, sanitização estrita de `Set-Cookie` (apenas nomes), Ponte Local desligada por padrão (`enabled: false`, `host: '127.0.0.1'`) e build de produção validado (`tsc && vite build`, 0 erros).

O único item não implementado nesta onda é `APPSEC-09` (persistência de Audit Log / `ticketRef` em Dexie), **mantido intencionalmente no backlog futuro por decisão explícita do usuário**. Não há achados `CRIT`, `HIGH` ou `MED` em aberto.

### Evolução de Achados (Onda 3 → Revalidação Pós-Onda 4)

| Severidade | Onda 3 (Abertos) | Pós-Onda 4 (Fechados) | Pós-Onda 4 (Backlog Aceito) | Pós-Onda 4 (Abertos Bloqueantes) |
| :--- | :---: | :---: | :---: | :---: |
| **CRIT** | 0 | 0 | 0 | **0** |
| **HIGH** | 1 (`APPSEC-01`) | 1 (`APPSEC-01`) | 0 | **0** |
| **MED** | 4 (`APPSEC-02..05`) + `QA-01` | 5 (`APPSEC-02..05`, `QA-01`) | 0 | **0** |
| **LOW** | 4 (`APPSEC-06..09`) + `QA-03`, `QA-05` | 5 (`APPSEC-06..08`, `QA-03`, `QA-05`) | 1 (`APPSEC-09` — Dexie Audit Log) | **0** |

---

## 2. Revalidação Pós-Onda 4 — Evidências de Fechamento (`Arquivo:Linha`)

| ID | Severidade | Status Pós-Onda 4 | Evidências Verificadas no Código (`Arquivo:Linha`) |
| :--- | :---: | :---: | :--- |
| **`APPSEC-01`** | **HIGH** | **FECHADO** | `src/core/services/public-files-checker.ts:12,185-282,287-301` e `src/core/engines/surface-extractor.ts:21,404-460`: `redirect: 'follow'` substituído por `redirect: 'manual'` com limite de até `3` saltos (`MAX_REDIRECTS` / `MAX_JS_REDIRECTS`); `opaqueredirect` e status `301/302/303/307/308` têm o header `Location` resolvido e validado com `TargetValidator.parsePublicTarget()` + igualdade estrita de `origin` **antes** de seguir qualquer salto. Varredura em `src/` confirma `0` ocorrências de `redirect: 'follow'`. |
| **`APPSEC-02`** | **MED** | **FECHADO** | `src/core/utils/target-validator.ts:19-50,73-122,187-191`: normalização IPv6 (`normalizeIpv6Host`), extração e validação IPv4-mapped IPv6 (`extractMappedIpv4` cobrindo forma pontuada `::ffff:127.0.0.1` e hexadecimal `::ffff:7f00:1`), ULA `fc00::/7` (`0xfc00..0xfdff`), link-local `fe80::/10` (`0xfe80..0xfebf`) e método `parsePublicTarget()`. Bloqueio anti-SSRF padrão aplicado em `src/core/services/scope-manager.ts:13-19,35-45`, `src/core/services/public-files-checker.ts:369-375`, `src/core/engines/surface-extractor.ts:358-367` e `src/background/service-worker.ts:396-402,415-419,459-473,619-639`. |
| **`APPSEC-03` & `QA-01`** | **MED** | **FECHADO** | `src/background/service-worker.ts:525-529` valida `sender.id !== chrome.runtime.id || sender.tab` no `onMessage`; `src/background/service-worker.ts:628-641` valida `chrome.tabs.get(message.tabId)` e `parsePublicTarget(tab.url)` em `CONFIRM_SCOPE`; `src/background/service-worker.ts:466-491` valida a URL real da aba **antes** de checar escopo e disparar `PublicFilesChecker.checkOrigin` em `CHECK_PUBLIC_FILES`. |
| **`APPSEC-04`** | **MED** | **FECHADO** | `src/background/service-worker.ts:55-58` (`clearTabState`) remove `auditCache` e revoga escopo via `scheduleScopeClear`, acionado em páginas restritas (`chrome://`, `about:blank`, `file://`) em `tabs.onUpdated` (`:512-518`), `runTechExtraction` (`:261-266`), `handleGetTabAudit` (`:321-332`), `handleSurfaceExtract` (`:352-355`), `handleJsEndpointsExtract` (`:416-419`), `handleCheckPublicFiles` (`:470-473`) e `tabs.onRemoved` (`:694-696`). |
| **`QA-05`** | **LOW** | **FECHADO** | `src/background/service-worker.ts:23,33-53,115-116`: fila determinística `pendingScopeClears` (`scheduleScopeClear` / `waitPendingScopeClear`) garante que o reset de escopo em `onHeadersReceived` seja aguardado em `runTechExtraction` (`:276`), `handleGetTabAudit` (`:334`), `handleJsEndpointsExtract` (`:394`), `handleCheckPublicFiles` (`:453`) e `CONFIRM_SCOPE` (`:608`). |
| **`APPSEC-05`** | **MED** | **FECHADO** | `src/background/service-worker.ts:551-555,581-589` bloqueia IPs/hostnames privados, locais ou inválidos (e IPs em `crt.sh`) em `FETCH_OSINT` e `FETCH_SUBDOMAINS`; `src/core/services/shodan-client.ts:38-53` e `src/core/services/subdomain-scanner.ts:11-26` revalidam os alvos e aplicam `encodeURIComponent` em `ip`, `apiKey` e `rootDomain`. |
| **`APPSEC-06`** | **LOW** | **FECHADO** | `src/core/engines/surface-extractor.ts:282-288`: `decodeURIComponent(trimmed)` em links `mailto:` envolvido em `try/catch` com fallback seguro para `trimmed`. |
| **`QA-03`** | **LOW** | **FECHADO** | `src/ui/sidepanel/store/useAuditStore.ts:136-156`: `shouldReset = originChanged || audit === null` reseta `loadingSurface`, `loadingJsEndpoints`, `loadingPublicFiles`, `loadingOsint`, `loadingSubs`, `loadingScope` e todos os campos `*Error` quando `audit === null`. |
| **`APPSEC-07`** | **LOW** | **FECHADO** | `src/ui/sidepanel/components/recon/DorksSection.tsx:19-35,60-63`: `isAllowedDorkUrl` valida `new URL(rawUrl)` exigindo `protocol === 'https:'` e hostname estritamente em `ALLOWED_DORK_HOSTS` (`google.com`, `www.google.com`, `shodan.io`, `www.shodan.io`, `search.censys.io`, `censys.io`). |
| **`APPSEC-08`** | **LOW** | **FECHADO** *(nota opcional)* | `src/core/services/shodan-client.ts:16-31,87-90` e `src/core/services/subdomain-scanner.ts:3,21-33,54-56` aplicam `credentials: 'omit'`, `cache: 'no-store'` e timeout de `8_000 ms` via `AbortController`. *(Nota de hardening opcional para fases futuras: `service-worker.ts:98-103` mantém sanitização completa de `set-cookie`; filtragem adicional de cabeçalhos raros como `www-authenticate`/`proxy-authenticate` em `rawHeaders` pode ser adicionada oportunamente sem risco bloqueante.)* |
| **`APPSEC-09`** | **LOW** | **BACKLOG ACEITO** | `src/ui/sidepanel/components/recon/ScopeGuardBanner.tsx:37,167-185`: persistência de Audit Log (`ticketRef`) em Dexie mantida intencionalmente no backlog futuro por decisão explícita do usuário na Onda 4. |

---

## 3. Controles de Base Reconfirmados Pós-Onda 4

| Controle Auditado | Status | Evidência (`Arquivo:Linha`) |
| :--- | :---: | :--- |
| **Permissões MV3 (`manifest.json`)** — Zero permissões novas (`activeTab`, `tabs`, `scripting`, `storage`, `webRequest`, `sidePanel`, `host_permissions: ["<all_urls>"]`). | **CONFORME** | `manifest.json:6-16` |
| **Ausência de XSS / Injeção de Código / Shell Injection** — Varredura em `src/**` com `0` ocorrências de `eval`, `new Function`, `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `child_process`, `spawn`, `execSync`, `execFile`. | **CONFORME** | `src/**` (grep limpo); `src/ui/sidepanel/components/recon/PublicFilesSection.tsx:228-246` |
| **Isolamento de Execução DOM (`ISOLATED` world)** — `NAT-01` e coleta `script[src]` do `NAT-02` rodam em `world: 'ISOLATED'`, sem acesso a senhas, `localStorage`, `sessionStorage` ou `document.cookie`. | **CONFORME** | `src/core/engines/surface-extractor.ts:35-120`; `src/background/service-worker.ts:360-364,424-428` |
| **Sanitização de `Set-Cookie`** — Header `set-cookie` nunca é persistido em `rawHeaders`; apenas nomes são extraídos para `cookieNames`. | **CONFORME** | `src/background/service-worker.ts:60-65,98-102` |
| **Ponte Local Desligada por Padrão e Denylist de Ferramentas** — `enabled: false`, `host: '127.0.0.1'`, `port: 0`; zero ocorrências de `sqlmap`, `wapiti`, `zaproxy`, `hydra`, `ffuf` ou DoS. | **CONFORME** | `src/core/services/config-manager.ts:3-7,30-69`; `src/**` (grep limpo) |

---

## 4. Histórico dos Achados Originais da Onda 3 (Referência)

Todos os itens abaixo foram levantados na auditoria da Onda 3 e revalidados na Seção 2 acima:

- **`APPSEC-01` (HIGH — Fechado na Onda 4):** Blind SSRF / redirecionamento cross-origin com `redirect: 'follow'` em `public-files-checker.ts` e `surface-extractor.ts`.
- **`APPSEC-02` (MED — Fechado na Onda 4):** Bloqueio anti-SSRF padrão ausente nas ações ativas e cobertura IPv6 incompleta (`fe80::/10`, `::ffff:*`) em `target-validator.ts`.
- **`APPSEC-03` & `QA-01` (MED — Fechados na Onda 4):** Ausência de verificação de `sender` no `onMessage` e ausência/atraso na validação de `chrome.tabs.get(tabId)` em `CONFIRM_SCOPE` e `CHECK_PUBLIC_FILES`.
- **`APPSEC-04` (MED — Fechado na Onda 4):** Cache e escopo retidos ao navegar para páginas restritas (`chrome://`, `about:blank`, `file://`).
- **`APPSEC-05` (MED — Fechado na Onda 4):** Envio de alvos privados para OSINT externo (`Shodan`, `ipwho.is`, `crt.sh`) e falta de validação/encoding em `ShodanClient`.
- **`APPSEC-06` (LOW — Fechado na Onda 4):** `decodeURIComponent` sem `try/catch` em links `mailto:` em `surface-extractor.ts`.
- **`APPSEC-07` (LOW — Fechado na Onda 4):** Validação permissiva `startsWith('https://')` em `DorksSection.tsx`.
- **`APPSEC-08` (LOW — Fechado na Onda 4):** Ausência de `AbortController` e `credentials: 'omit'` em `ShodanClient` e `SubdomainScanner`.
- **`APPSEC-09` (LOW — Backlog futuro aceito):** Persistência de Audit Log (`ticketRef`) em Dexie.

---

## 5. Matriz Final de Conformidade (`CONTEXTO-PROJETO.md` e Docs Fase V)

| Requisito | Status Final | Observação |
| :--- | :---: | :--- |
| Extensão MV3 100% nativa primeiro (Windows/Linux/macOS, sem Docker/servidor externo) | **OK** | Nenhum binário ou servidor externo exigido. |
| `manifest.json` sem novas permissões | **OK** | Intacto (`manifest.json:6-16`). |
| Sem ferramentas proibidas (`sqlmap`, `wapiti`, `zaproxy`, exploits, brute force, DoS) | **OK** | Zero ocorrências em `src/**`. |
| Ponte Local desligada por padrão (`enabled: false`, `127.0.0.1`) | **OK** | `config-manager.ts:3-7,46-64`. |
| Isolamento por `tabId`, reset em mudança de `origin` e em páginas restritas | **OK** | `clearTabState`, `pendingScopeClears` e `shouldReset` em `useAuditStore.ts`. |
| Travas de escopo (`chrome.storage.session`, TTL 30 min, UI + SW, `sender` + `tabs.get`) | **OK** | Validado na UI e no Service Worker. |
| Sanitização de `Set-Cookie` (apenas nomes) | **OK** | `service-worker.ts:98-102`. |
| Anti-SSRF / Bloqueio de redes privadas e redirects cross-origin (`redirect: 'manual'`) | **OK** | `APPSEC-01`, `APPSEC-02` e `APPSEC-05` fechados. |
| Audit Log local de escopo em Dexie (`APPSEC-09`) | **BACKLOG** | Postergado intencionalmente por decisão do usuário na Onda 4. |

---

## 6. Veredito Final

- **Veredito:** **`APROVADO`**
- **Conclusão:** A Fase V do **Panoptes Inspector** está **aprovada sob a perspectiva de AppSec e conformidade** para encerramento, testes manuais/E2E no navegador (Chrome/Brave/Edge) e empacotamento a partir de `dist/`.
- **Itens opcionais de backlog futuro (não bloqueantes):**
  1. Persistência do Audit Log local (`ticketRef` e eventos `NAT-02`/`NAT-06`) em Dexie (`APPSEC-09`).
  2. Cobertura adicional de CGNAT (`100.64.0.0/10`) em `TargetValidator.isLocalOrPrivateHost` e denylist preventiva para cabeçalhos `www-authenticate`/`proxy-authenticate` em `rawHeaders`.
