# 03 — Relatório de Auditoria de QA (Fase V — Onda 3)

- **Projeto:** Panoptes Inspector (Extensão Manifest V3)
- **Repositório:** `/home/bruno/OpenBotDocker/panoptes`
- **Auditor:** `@QA-Testes` (Qualidade e Testes Automatizados)
- **Modo:** Estritamente somente leitura em `src/**`, `manifest.json`, `package.json` e configs de build
- **Data:** 2026-12-29
- **Referências:** `docs/01-CATALOGO-PRESETS-RECON.md` e `docs/02-ARQUITETURA-FASE5.md`
- **Veredito Geral:** **COM RESSALVAS** (Build verde com 0 erros e requisitos críticos aprovados; 1 ressalva `MED` e 4 `LOW` não-bloqueantes)

---

## 1. Runtime vs. Estático

| Verificação | Modo | Status | Evidência |
| :--- | :---: | :---: | :--- |
| Compilação TypeScript e bundle Vite (`npm run build`) | **Runtime** | ✓ APROVADO | Node `v22.24.0`, npm `10.9.9`, `1546 modules transformed`, `✓ built in 1.59s`, `exit code 0` |
| Varredura de padrões proibidos em `src/` | **Estático** | ✓ APROVADO | 0 ocorrências de `eval(`, `new Function`, `dangerouslySetInnerHTML`, `innerHTML`, `child_process`, `shell: true`, `sqlmap`, `wapiti`, `zaproxy`, `hydra`, `ffuf` |
| Permissões do `manifest.json` | **Estático** | ✓ APROVADO | Apenas `activeTab`, `tabs`, `scripting`, `storage`, `webRequest`, `sidePanel` + `<all_urls>` (0 novas permissões) |
| Isolamento por `tabId` / `requestSeq` | **Estático** | ✓ APROVADO | `useAuditStore.ts`, `sidepanel.tsx` |
| Reset de estado e escopo no SW ao trocar `origin` | **Estático** | ✓ APROVADO | `service-worker.ts` |
| `public-files-checker.ts` (fallback, soft-404, timeout, teto) | **Estático** | ✓ APROVADO | `public-files-checker.ts` |
| 44 regras legadas + `inlinePatterns` + `cookieNames` + `implies` | **Estático** | ✓ APROVADO | `legacy-catalog.ts`, `extended-rules.ts`, `tech-fingerprint.ts` |
| `NAT-01`/`NAT-02`, `NAT-07..09` e `ScopeGuardBanner.tsx` | **Estático** | COM RESSALVAS | Detalhes na Seção 3 |
| Testes E2E em navegador real (Chrome/Brave/Edge) | **Não executado** | Bloqueado neste host | Sem instância de browser com a extensão carregada; validação funcional feita por inspeção estática |

---

## 2. Saída Literal do Build (`npm run build`)

Comando executado em `/home/bruno/OpenBotDocker/panoptes`: `node -v && npm -v && npm run build`

```text
v22.24.0
10.9.9

> panoptes-inspector@0.1.0 build
> tsc && vite build

vite v5.4.21 building for production...
✓ 1546 modules transformed.
dist/service-worker-loader.js                0.05 kB
dist/manifest.json                           0.58 kB │ gzip:  0.34 kB
dist/src/ui/sidepanel/sidepanel.html         0.68 kB │ gzip:  0.43 kB
dist/assets/config-manager-Hn5FFO3l.js       3.38 kB │ gzip:  1.37 kB
dist/assets/service-worker.ts-DLw4wxQM.js   34.74 kB │ gzip: 11.80 kB
dist/assets/sidepanel.html-CiVRavcz.js     215.30 kB │ gzip: 61.99 kB
✓ built in 1.59s
```

Resultado: **0 erros TypeScript, 0 erros Vite**.

---

## 3. Checklist de Conformidade (`Arquivo:Linha`)

### 3.1 Isolamento por `tabId` e `requestSeq`
- ✓ `src/ui/sidepanel/store/useAuditStore.ts:61-65` — Estado particionado em `byTabId: Record<number, TabPanelSlice>`.
- ✓ `src/ui/sidepanel/store/useAuditStore.ts:107-129` — `beginRequest` incrementa `requestSeq` monotonicamente; `setTabAudit` descarta respostas antigas (`if (requestSeq < existing.requestSeq) return state;`).
- ✓ `src/ui/sidepanel/store/useAuditStore.ts:131-156` — Limpa erros e flags de loading ao detectar `originChanged`.
- ✓ `src/ui/sidepanel/store/useAuditStore.ts:159-225` — `patchTabOsint`, `patchTabSubdomains` e `patchTabRecon` validam `existing.audit.origin === expectedOrigin`.
- ✓ `src/ui/sidepanel/sidepanel.tsx:171-176` — `chrome.tabs.onUpdated` ignora abas em segundo plano (`if (tabId !== activeTabIdRef.current) return;`).
- ✓ `src/ui/sidepanel/sidepanel.tsx:178-180` — `chrome.tabs.onRemoved` remove o slice com `useAuditStore.getState().removeTab(tabId)`.

### 3.2 Reset de Estado e Escopo no Service Worker
- ✓ `src/background/service-worker.ts:66-76` — Sanitização de `set-cookie`: extrai apenas o nome antes de `=` para `cookieNames` e nunca persiste valores em `rawHeaders`.
- ✓ `src/background/service-worker.ts:86-100` — Ao mudar `origin` na mesma aba (`!sameOrigin`), revoga escopo (`ScopeManager.clearTab`) e reinicia o registro sem `ip`, `osint`, `subdomains`, `recon` e com `technologies: []`.
- ✓ `src/background/service-worker.ts:263-282` — `runTechExtraction` também revoga escopo e zera o cache quando a origem muda.
- ✓ `src/background/service-worker.ts:343-429` — `handleJsEndpointsExtract` e `handleCheckPublicFiles` exigem `ScopeManager.getValidScope` no SW e revalidam a origem após o `await`.
- ✓ `src/background/service-worker.ts:553-556` — `tabs.onRemoved` limpa `auditCache` e `ScopeManager.clearTab(tabId)`.

### 3.3 Arquivos Públicos (`public-files-checker.ts`)
- ✓ `src/core/services/public-files-checker.ts:9-11` — Teto de `131_072` bytes (128 KB), preview de `4_096` chars e timeout de `5_000` ms.
- ✓ `src/core/services/public-files-checker.ts:19-23` — Allowlist fixa: `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt` com `fallbackPath: '/security.txt'`.
- ✓ `src/core/services/public-files-checker.ts:25-30` — `isSoft404` detecta `text/html`, `<!doctype html` e `<html`.
- ✓ `src/core/services/public-files-checker.ts:97-102` — Calcula `expiresExpired = parsedDate < Date.now()` para `security.txt` (RFC 9116).
- ✓ `src/core/services/public-files-checker.ts:181-205` — Usa `credentials: 'omit'`, `cache: 'no-store'`, `redirect: 'follow'` e sinaliza `redirected_external` quando `!TargetValidator.isSameOrigin(finalUrl, origin)`.
- ✓ `src/core/services/public-files-checker.ts:282-291` — Fallback para `/security.txt` quando `not_found` ou `soft_404`, marcando `fallbackUsed: true`.

### 3.4 Fingerprints (`tech-fingerprint.ts` e `fingerprints/*`)
- ✓ `src/core/engines/fingerprints/legacy-catalog.ts` — **44 regras legadas** preservadas integralmente (contagem direta de `name:`).
- ✓ `src/core/engines/fingerprints/extended-rules.ts:3-41` — Regras aditivas com `inlinePatterns` e `cookieNames` (somente nomes).
- ✓ `src/core/engines/tech-fingerprint.ts:100-116` — Avaliação ativa de `inlinePatterns` e `cookieNames`.
- ✓ `src/core/engines/tech-fingerprint.ts:128` — `minConfidence` padrão `50`, mantendo compatibilidade retroativa com sinais únicos (`url: 50`, `inline: 55`, `cookie: 55`, `link: 60`, `dom: 65`, `script: 75`, `header/meta: 85`, `runtime: 90`).
- ✓ `src/core/engines/tech-fingerprint.ts:141-208` — Resolução transitiva de `implies` via BFS com `queuedNames` e `visitedImplies` (`Set<string>`), protegida contra ciclos.

### 3.5 Superfície (`NAT-01`/`NAT-02`), Dorks (`NAT-07..09`) e `ScopeGuardBanner.tsx`
- ✓ `src/core/engines/surface-extractor.ts:38-115` — `collectSurfaceSnapshot` injetado em `world: 'ISOLATED'` (`service-worker.ts:313-317`), sem acessar cookies/storage/senhas; caps de 500 âncoras, 100 scripts, 40 blocos inline × 8 KB, 120 KB de texto.
- ✓ `src/core/engines/surface-extractor.ts:17-20,345-457` — `NAT-02` limitado a 15 scripts, 512 KB/script, 3s/script, 12s global, `credentials: 'omit'`, sem `eval`.
- ✓ `src/core/services/dorks-generator.ts:4-165` — Puro e síncrono; sanitiza tokens via `TargetValidator.sanitizeTargetToken`; retorna `entries: []` para hosts locais/privados; gera templates Google/Shodan/Censys alinhados ao catálogo.
- ✓ `src/ui/sidepanel/components/recon/DorksSection.tsx:42-45` — Valida prefixo `https://` e abre exatamente 1 aba por clique (`chrome.tabs.create`).
- ✓ `src/ui/sidepanel/components/recon/ScopeGuardBanner.tsx:156-165` — Checkbox obrigatório desmarcado por padrão com o texto exato especificado em `docs/01-CATALOGO-PRESETS-RECON.md`.
- ✓ `src/core/services/config-manager.ts:3-7` — `DEFAULT_LOCAL_BRIDGE_CONFIG` mantém ponte local desligada (`enabled: false`, `host: '127.0.0.1'`, `port: 0`).

---

## 4. Ressalvas e Pontos de Melhoria

| ID | Severidade | Local (`Arquivo:Linha`) | Descrição | Impacto / Recomendação |
| :--- | :---: | :--- | :--- | :--- |
| QA-01 | **MED** | `src/background/service-worker.ts:497-516` | `CONFIRM_SCOPE` grava `expectedOrigin` em `chrome.storage.session` sem checar se `chrome.tabs.get(tabId).url` realmente corresponde a `expectedOrigin` naquele instante. | Baixo risco na UI atual (pois `RUN_JS_ENDPOINTS` e `CHECK_PUBLIC_FILES` revalidam `tab.url`), mas validar `tab.url` em `CONFIRM_SCOPE` endurece o SW contra mensagens fora de sincronia. |
| QA-02 | **LOW** | `src/ui/sidepanel/components/recon/ScopeGuardBanner.tsx:167-185` | `ticketRef` é apenas estado local da tela e não é enviado em `CONFIRM_SCOPE` nem gravado em trilha de auditoria Dexie. | Atende à Onda 2 sem servidor externo, mas fica pendente para cumprir integralmente o critério "Audit Log local" de `docs/01-CATALOGO-PRESETS-RECON.md:694`. |
| QA-03 | **LOW** | `src/ui/sidepanel/store/useAuditStore.ts:131-155` | `originChanged` retorna `false` quando o novo `audit` é `null` (ex.: navegação para `chrome://extensions`). | Eventuais flags `loading*` anteriores podem permanecer `true` até o callback expirar; considerar resetar quando `audit === null`. |
| QA-04 | **LOW** | `src/core/services/public-files-checker.ts:9-11` | Usa teto/timeout unificados (`128 KB` / `5s`) conforme `docs/02-ARQUITETURA-FASE5.md`, diferindo de `docs/01-CATALOGO-PRESETS-RECON.md:48-49` (`sitemap.xml`: `512 KB`/`6s`; `security.txt`: `32 KB`/`5s`). | Não é bug (128 KB / 5s é mais seguro e conservador), apenas pequena divergência documental a alinhar. |
| QA-05 | **LOW** | `src/background/service-worker.ts:88` | `void ScopeManager.clearTab(details.tabId)` é disparado sem `await` em `onHeadersReceived`. | Mitigado por `ScopeManager.getValidScope` (`src/core/services/scope-manager.ts:38-40`), que remove a chave se `auth.origin !== origin`. |

---

## 5. Integridade do Repositório e Veredito

- Nenhum arquivo em `src/**`, `manifest.json`, `package.json` ou configurações de build foi alterado durante esta auditoria.
- Único arquivo gravado: `/home/bruno/OpenBotDocker/panoptes/docs/03-QA-REPORT.md`.
- Não houve varredura de `node_modules/`, `dist/`, `.git/` ou leitura de `.env`.

**Veredito Final:** **COM RESSALVAS** — pronta para aceite da Onda 3 do ponto de vista de QA estático e build, recomendando-se endereçar `QA-01` (validação de `tab.url` em `CONFIRM_SCOPE`) e executar o checklist manual no navegador real antes do release.
