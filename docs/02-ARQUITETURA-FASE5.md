# 02 — Arquitetura Brownfield da Fase V (Suite de Reconhecimento "1-Clique" 100% Extensão)

- **Projeto:** Panoptes Inspector (Extensão Manifest V3 — Chrome / Brave / Edge)
- **Repositório alvo:** `/workspace/panoptes` *(host Linux: `/home/bruno/OpenBotDocker/panoptes`)*
- **Autor:** `@TechLead-Arquiteto`
- **Fase / Onda:** Fase V — Onda 1 (Especificação Brownfield em modo somente leitura no código-fonte)
- **Destino definitivo:** `docs/02-ARQUITETURA-FASE5.md` *(salvo temporariamente em `/var/lib/openbot/OpenBot/Shared/panoptes/docs/02-ARQUITETURA-FASE5.md` enquanto `/home/bruno/OpenBotDocker/panoptes` estiver somente leitura para o usuário `openbot`)*

---

## 1. Diagnóstico Brownfield do Estado Atual

### 1.1 Inventário Real do Repositório

A inspeção direta de `manifest.json`, `package.json`, `tsconfig.json`, `vite.config.ts` e dos 9 arquivos em `src/` confirma a linha de base atual:

| Arquivo | Linhas | Papel Atual | Observação Arquitetural |
| :--- | :---: | :--- | :--- |
| `src/background/service-worker.ts` | 254 | `webRequest` passivo, sonda `MAIN` world (`runtimeProbeWorker`), `auditCache: Map<number, TabAuditState>`, mensageria MV3 | Concentra lógica de estado por aba; apresenta vazamento entre origens na mesma aba |
| `src/core/engines/headers-analyzer.ts` | 86 | Nota determinística OWASP (`A+` a `F`) | Puro, estável, sem alterações previstas |
| `src/core/engines/tech-fingerprint.ts` | 439 | Catálogo monolítico de 37 regras (`TECH_CATALOG`) + `TechFingerprintEngine.analyze()` | Coleta `inlinePatterns`, mas ainda não o avalia; `confidence` fixo em `100` |
| `src/core/engines/cve-scanner.ts` | 94 | Base local offline de CVEs por tecnologia/versão | Consumido diretamente por `TechFingerprintEngine` |
| `src/core/services/config-manager.ts` | 20 | Persistência BYOK (`chrome.storage.local`) da chave Shodan | Ponto de extensão natural para configurações locais futuras |
| `src/core/services/shodan-client.ts` | 98 | Shodan API + fallback InternetDB/ipwho.is | Estável; sem alteração estrutural |
| `src/core/services/subdomain-scanner.ts` | 39 | CT Logs via `crt.sh` + `extractRootDomain()` | Helper `extractRootDomain` está duplicado em `sidepanel.tsx` |
| `src/ui/sidepanel/sidepanel.html` | 20 | Shell HTML escuro (`#0f172a`) | Sem alteração estrutural |
| `src/ui/sidepanel/sidepanel.tsx` | 408 | SPA React 18 com 4 abas (`TECHS`, `HEADERS`, `OSINT`, `SUBS`) + modal BYOK | Estilos inline escuros (sem Tailwind); estado React local sem guarda contra *stale responses* |

### 1.2 Restrições da Stack Travada (Verificadas)

- **Compilação:** TypeScript `5.4.5` com `"strict": true`, `"noEmit": true`, `"moduleResolution": "bundler"`, validação obrigatória via `npm run build` (`tsc && vite build`).
- **UI e Estado:** React `18.3.1`, `lucide-react` `0.400.0`, `zustand` `4.5.2` *(já instalada em `package.json`, pronta para uso na Fase V)* e `dexie` `3.2.4` *(já instalada, reservada para histórico futuro opcional; não necessária para cache efêmero de sessão)*.
- **Estilização:** Tailwind CSS **não** está instalado. A UI da Fase V deve preservar o sistema visual escuro existente (`#0f172a`, `#1e293b`, `#334155`, `#0284c7`, `#38bdf8`, `#10b981`, `#ef4444`, `#eab308`, `monospace`) via estilos inline ou CSS dedicado em `src/ui/sidepanel/`, sem adicionar pacotes externos.
- **Permissões MV3 (`manifest.json`):** `activeTab`, `tabs`, `scripting`, `storage`, `webRequest`, `sidePanel` e `host_permissions: ["<all_urls>"]`. **Nenhuma permissão nova é necessária para a Fase V.**

### 1.3 Defeitos Latentes Identificados no Código Atual (Corrigidos na Fase V)

1. **Vazamento de cache entre origens na mesma aba (`service-worker.ts:46-58`):** `onHeadersReceived` herda `existing.ip`, `existing.technologies`, `existing.osint` e `existing.subdomains` mesmo quando a aba navega para outra `origin` (ex.: `a.com` -> `b.com`). Na Fase V, isso causaria vazamento de dados de reconhecimento e, criticamente, de **confirmação de escopo** entre domínios distintos.
2. **Condição de corrida em respostas assíncronas (`sidepanel.tsx:74-120`):** callbacks de `chrome.runtime.sendMessage` chamam `setAudit((prev) => ...)` sem conferir se o `tabId` e a `origin` da resposta ainda correspondem à aba ativa.
3. **Listener global de atualização (`sidepanel.tsx:125-127`):** `chrome.tabs.onUpdated` ignora o parâmetro `_tabId`; qualquer aba carregando em segundo plano dispara `requestActiveTabAudit(true)` na aba ativa.
4. **Duplicação de contratos e utilitários:** `TabAuditState` está declarado duas vezes (`service-worker.ts:7` e `sidepanel.tsx:13`) e `extractRootDomain` / `getRootDomainFromUrl` existem duplicados (`subdomain-scanner.ts:2` e `sidepanel.tsx:25`).
5. **Sobrescrita e retenção de `Set-Cookie` (`service-worker.ts:39-41`):** múltiplos cabeçalhos `Set-Cookie` se sobrescrevem em `rawHeaders['set-cookie']`, e valores de cookie de sessão ficam armazenados em texto claro no cache da aba.

---

## 2. Arquitetura Alvo da Fase V (100% Extensão Primeiro)

A Fase V opera integralmente no navegador (Windows, Linux e macOS), sem servidor externo, respeitando a separação de contextos de segurança do Manifest V3.

```mermaid
flowchart TD
    subgraph PageContext["Contexto da Aba Alvo (tabId)"]
        MAIN["MAIN World (existente)<br/>runtimeProbeWorker()"]
        ISOLATED["ISOLATED World (novo)<br/>collectSurfaceSnapshot()"]
    end

    subgraph SW["Service Worker MV3 (service-worker.ts)"]
        CACHE["auditCache Map&lt;tabId, TabAuditState&gt;"]
        SESSION["chrome.storage.session<br/>ScopeAuthorization por (tabId, origin)"]
        VAL["target-validator.ts<br/>URL / Origin / RootDomain"]
        SURF["surface-extractor.ts<br/>Parser puro de links, emails e endpoints JS"]
        PUB["public-files-checker.ts<br/>fetch credentials:omit + timeout + anti-soft-404"]
        DORK["dorks-generator.ts<br/>Gerador puro Google / Shodan / Censys"]
        TECH["tech-fingerprint.ts<br/>+ fingerprints/* modular"]
        SCOPE["scope-manager.ts<br/>Gate de escopo autorizado + TTL"]
        BRIDGE["local-bridge-types.ts (futuro)<br/>desligado por padrão (127.0.0.1)"]
    end

    subgraph UI["Side Panel React 18 (src/ui/sidepanel/)"]
        STORE["useAuditStore (Zustand)<br/>byTabId + activeTabId + requestSeq"]
        SHELL["sidepanel.tsx<br/>TECHS | HEADERS | OSINT | SUBS | RECON"]
        RECON["components/recon/*<br/>ScopeGuard + Surface + PublicFiles + Dorks"]
    end

    MAIN --> TECH
    ISOLATED --> SURF
    VAL --> SURF
    VAL --> PUB
    VAL --> DORK
    SCOPE <--> SESSION
    SCOPE --> PUB
    SURF --> CACHE
    PUB --> CACHE
    TECH --> CACHE
    DORK -.->|"geração pura sob demanda"| RECON
    CACHE <-->|"RuntimeMessage (tabId + expectedOrigin)"| STORE
    STORE --> SHELL
    SHELL --> RECON
    SCOPE -.->|"futuro opcional"| BRIDGE
```

### Princípios Estruturantes

- **Separação Passivo vs. Ativo-Leve:**
  - *Passivo local (zero tráfego extra ao alvo):* `SurfaceExtractor` (lê apenas o DOM já carregado na aba via `ISOLATED` world) e `DorksGenerator` (gera links de consulta externa sem abrir nada automaticamente).
  - *Ativo leve (requisições HTTP diretas ao alvo):* `PublicFilesChecker` (3 `GET` fixos na `origin` ativa: `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`). **Exige confirmação explícita de escopo para o par `(tabId, origin)` antes da execução.**
- **Isolamento de Mundo (`ISOLATED` vs `MAIN`):** a coleta de superfície (`collectSurfaceSnapshot`) executa em `world: 'ISOLATED'` para impedir interferência de scripts hostis da página (ex.: *prototype pollution* em `Array.prototype` ou interceptação de coletores). O `runtimeProbeWorker` permanece em `world: 'MAIN'` apenas para leitura de globais `window.*`.
- **Ponte Local (`127.0.0.1`) desacoplada:** a Fase V define somente o contrato de configuração opcional (`LocalBridgeConfig` com `enabled: false` por padrão) sem criar servidor, sem abrir sockets e sem exigir dependências externas.

---

## 3. Fronteira de Arquivos e Propriedade na Onda 2

Para evitar qualquer conflito de edição entre agentes na Onda 2, a fronteira de arquivos é **100% disjunta por diretório**:

- **`@Recon-Engine-Dev`:** `src/core/**` e `src/background/**`
- **`@Front-Pleno`:** `src/ui/**`

| Arquivo | Ação | Dono (Onda 2) | Responsabilidade Exata |
| :--- | :---: | :---: | :--- |
| `src/core/types/audit.ts` | **Criar** | `@Recon-Engine-Dev` | Fonte única de tipos: `TargetContext`, `ScopeAuthorization`, `TabReconState`, `TabAuditState`, `RuntimeMessage`, `RuntimeResponseMap` |
| `src/core/utils/target-validator.ts` | **Criar** | `@Recon-Engine-Dev` | Parsing/validação estrita de URL `http(s):`, bloqueio de esquemas restritos, extração unificada de `rootDomain` e detecção de host local/privado |
| `src/core/engines/surface-extractor.ts` | **Criar** | `@Recon-Engine-Dev` | Função injetável `collectSurfaceSnapshot()` (`ISOLATED` world) + analisador puro `SurfaceExtractor.analyze(snapshot, target)` (links, e-mails, endpoints JS) |
| `src/core/services/public-files-checker.ts` | **Criar** | `@Recon-Engine-Dev` | Checagem 1-clique de `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt` com `AbortController`, limite de bytes, `credentials: 'omit'` e detecção de soft-404 |
| `src/core/services/dorks-generator.ts` | **Criar** | `@Recon-Engine-Dev` | Geração determinística de dorks (Google, Shodan, Censys) para `hostname` / `rootDomain` com encoding estrito |
| `src/core/services/scope-manager.ts` | **Criar** | `@Recon-Engine-Dev` | Estado de confirmação de escopo por `(tabId, origin)` com TTL em `chrome.storage.session` + fallback em memória |
| `src/core/engines/fingerprints/types.ts` | **Criar** | `@Recon-Engine-Dev` | Tipos públicos de regra e evidência (`TechRule`, `TechEvidence`, `TechEvidenceSource`, `TechAnalyzeOptions`) |
| `src/core/engines/fingerprints/legacy-catalog.ts` | **Criar** | `@Recon-Engine-Dev` | Migração sem perda das 37 regras atuais do `TECH_CATALOG` |
| `src/core/engines/fingerprints/extended-rules.ts` | **Criar** | `@Recon-Engine-Dev` | Regras aditivas (WAF/CDN, headers modernos, `inlinePatterns`, `cookieNames`) sem quebrar as existentes |
| `src/core/engines/fingerprints/index.ts` | **Criar** | `@Recon-Engine-Dev` | Agregador ordenado do catálogo de regras |
| `src/core/engines/tech-fingerprint.ts` | **Evoluir** | `@Recon-Engine-Dev` | Mantém exports/assinaturas 100% retrocompatíveis; adiciona confiança ponderada, `evidence[]`, `inlinePatterns`, `cookieNames` e `implies` transitivo seguro |
| `src/core/services/subdomain-scanner.ts` | **Ajustar** | `@Recon-Engine-Dev` | Delega `extractRootDomain` para `target-validator.ts` mantendo assinatura pública idêntica |
| `src/core/services/config-manager.ts` | **Ajustar** | `@Recon-Engine-Dev` | Mantém `getShodanKey`/`setShodanKey` intactos; adiciona tipo/leitura opcional `LocalBridgeConfig` (`enabled: false` padrão) |
| `src/background/service-worker.ts` | **Evoluir** | `@Recon-Engine-Dev` | Reset por mudança de `origin`, sanitização de `Set-Cookie`, handlers de mensagens da aba `RECON`, limpeza em `tabs.onRemoved` |
| `src/ui/sidepanel/store/useAuditStore.ts` | **Criar** | `@Front-Pleno` | Store Zustand indexado por `tabId` (`byTabId`) com `activeTabId`, `requestSeq` e guardas anti-*stale state* |
| `src/ui/sidepanel/components/recon/ScopeGuardBanner.tsx` | **Criar** | `@Front-Pleno` | Painel de confirmação/revogação de escopo autorizado vinculado à `origin` ativa |
| `src/ui/sidepanel/components/recon/SurfaceSection.tsx` | **Criar** | `@Front-Pleno` | UI filtrável (links internos/externos, e-mails, endpoints JS) com botão copiar e contadores |
| `src/ui/sidepanel/components/recon/PublicFilesSection.tsx` | **Criar** | `@Front-Pleno` | Botão 1-clique (bloqueado sem escopo) + cards para `robots.txt`, `sitemap.xml`, `security.txt` com preview texto plano |
| `src/ui/sidepanel/components/recon/DorksSection.tsx` | **Criar** | `@Front-Pleno` | Cards agrupados (Google, Shodan, Censys) com cópia da query e abertura segura em nova aba |
| `src/ui/sidepanel/components/recon/ReconTab.tsx` | **Criar** | `@Front-Pleno` | Container da aba `RECON` conectando `ScopeGuardBanner`, `SurfaceSection`, `PublicFilesSection` e `DorksSection` |
| `src/ui/sidepanel/sidepanel.tsx` | **Evoluir** | `@Front-Pleno` | Remove duplicação de `TabAuditState`/`getRootDomainFromUrl`, pluga `useAuditStore`, corrige `tabs.onUpdated` e adiciona a 5ª aba `RECON` |

> **Ordem de sincronização na Onda 2:** `@Recon-Engine-Dev` cria `src/core/types/audit.ts` primeiro (usando exatamente os contratos congelados na Seção 4 abaixo) para que `@Front-Pleno` importe os tipos sem bloqueios e sem duplicação.

---

## 4. Contratos TypeScript (Strict Mode)

Todos os contratos abaixo são compatíveis com `"strict": true` em `tsconfig.json`.

### 4.1 Validação de Alvo e Escopo (`src/core/types/audit.ts` & `src/core/utils/target-validator.ts`)

```ts
export type AllowedProtocol = 'http:' | 'https:';

export interface TargetContext {
  url: string;
  origin: string;       // ex.: "https://app.exemplo.com.br"
  hostname: string;     // ex.: "app.exemplo.com.br"
  rootDomain: string;   // ex.: "exemplo.com.br"
  protocol: AllowedProtocol;
  isLocalOrPrivate: boolean; // localhost, 127.0.0.1, RFC1918, ::1
}

export interface ScopeAuthorization {
  tabId: number;
  origin: string;
  hostname: string;
  confirmedAt: number;  // epoch ms
  expiresAt: number;    // epoch ms (padrão: confirmedAt + 30 * 60 * 1000)
  ackVersion: 'v1';
}

export interface LocalBridgeConfig {
  enabled: false | boolean; // padrão SEMPRE false
  host: '127.0.0.1';
  port: number;             // padrão: 0 (não configurado)
}
```

Regras estritas de `TargetValidator` (`src/core/utils/target-validator.ts`):
- `parseTarget(rawUrl: string): TargetContext | null` — retorna `null` para URLs inválidas ou protocolos fora de `['http:', 'https:']` (`chrome:`, `chrome-extension:`, `file:`, `about:`, `javascript:`, `data:`).
- `extractRootDomain(hostname: string): string` — normaliza minúsculas, remove ponto final (`trailing dot`), trata TLDs compostos (`com.br`, `gov.br`, `org.br`, `edu.br`, `net.br`, `co.uk`, `org.uk`, `com.au`, `co.jp`) e retorna IPs intactos sem quebrar em octetos.
- `isSameOrigin(urlA: string, urlB: string): boolean` — comparação estrita por `new URL(...).origin`.

### 4.2 Extrator de Superfície (`src/core/engines/surface-extractor.ts`)

```ts
/** Payload serializável coletado no ISOLATED world da aba ativa */
export interface SurfaceSnapshot {
  pageUrl: string;
  anchors: Array<{ href: string; text?: string }>;
  formActions: string[];
  scriptSrcs: string[];
  /** Trechos truncados de scripts inline (máx. 40 scripts, 8 KB cada) */
  inlineScriptChunks: string[];
  /** Amostra truncada de texto visível + atributos mailto (máx. 120 KB) */
  textSample: string;
  mailtoHrefs: string[];
  truncated: boolean;
}

export interface SurfaceLink {
  url: string;
  origin: string;
  pathname: string;
  scope: 'internal' | 'subdomain' | 'external';
  source: 'anchor' | 'form' | 'script';
}

export interface SurfaceEmail {
  email: string;
  source: 'mailto' | 'text' | 'inline-script';
}

export type EndpointKind = 'api' | 'graphql' | 'websocket' | 'path' | 'asset-config';

export interface SurfaceEndpoint {
  endpoint: string;         // ex.: "/api/v1/users" ou "https://api.exemplo.com/graphql"
  kind: EndpointKind;
  source: 'inline-script' | 'script-src' | 'form' | 'anchor';
  sameOrigin: boolean;
}

export interface SurfaceReport {
  origin: string;
  pageUrl: string;
  extractedAt: number;
  truncated: boolean;
  stats: {
    internalLinks: number;
    subdomainLinks: number;
    externalLinks: number;
    emails: number;
    endpoints: number;
  };
  links: SurfaceLink[];         // deduplicado e ordenado, cap 300 itens
  emails: SurfaceEmail[];       // deduplicado, filtrado contra falsos positivos (ex.: img@2x.png)
  endpoints: SurfaceEndpoint[]; // deduplicado, cap 200 itens
}
```

Limites obrigatórios no coletor `collectSurfaceSnapshot()` (`ISOLATED` world):
- Máximo de `500` âncoras/links inspecionados, `100` scripts, `40` blocos inline com `slice(0, 8192)` cada e `textSample` com `slice(0, 120_000)`.
- Nunca dispara `fetch` para baixar bundles JS externos na Fase V (100% passivo sobre o DOM já carregado; leitura de bundles externos permanece fora de escopo para evitar tráfego não autorizado e travamento de memória).
- Nunca extrai valores de `<input type="password">`, `localStorage`, `sessionStorage` ou `document.cookie`.

### 4.3 Checador de Arquivos Públicos (`src/core/services/public-files-checker.ts`)

```ts
export type PublicFileKind = 'robots' | 'sitemap' | 'security_txt';

export type PublicFileStatus =
  | 'found'
  | 'not_found'
  | 'soft_404'
  | 'redirected_external'
  | 'timeout'
  | 'error';

export interface PublicFileParsedHighlights {
  /** Para robots.txt */
  disallowPaths?: string[];    // cap 50
  allowPaths?: string[];       // cap 20
  sitemaps?: string[];         // cap 20
  /** Para sitemap.xml */
  urlCount?: number;
  isSitemapIndex?: boolean;
  sampleUrls?: string[];       // cap 15
  /** Para /.well-known/security.txt */
  contacts?: string[];
  policy?: string;
  expires?: string;
  encryption?: string;
}

export interface PublicFileResult {
  kind: PublicFileKind;
  path: '/robots.txt' | '/sitemap.xml' | '/.well-known/security.txt';
  requestedUrl: string;
  finalUrl?: string;
  status: PublicFileStatus;
  httpStatus?: number;
  contentType?: string;
  byteLength: number;
  truncated: boolean;
  preview?: string;            // texto puro, máx. 4096 chars
  highlights?: PublicFileParsedHighlights;
  durationMs: number;
  errorMessage?: string;
}

export interface PublicFilesReport {
  origin: string;
  checkedAt: number;
  results: Record<PublicFileKind, PublicFileResult>;
}
```

Regras obrigatórias de `PublicFilesChecker.checkOrigin(origin: string)`:
- **Allowlist fechada de caminhos:** exclusivamente `/robots.txt`, `/sitemap.xml` e `/.well-known/security.txt` montados sobre `target.origin`. Nunca aceita caminho arbitrário vindo da UI.
- **Isolamento de credenciais:** `fetch(url, { method: 'GET', credentials: 'omit', cache: 'no-store', redirect: 'follow', signal })`.
- **Timeout e teto de banda:** `AbortController` de `5000 ms` por arquivo; leitura incremental via `response.body?.getReader()` interrompida ao atingir `131_072` bytes (128 KB).
- **Detecção de redirecionamento externo:** se `new URL(response.url).origin !== origin`, marca `status: 'redirected_external'` e **não** exibe corpo de terceiros.
- **Detecção de Soft-404:** se `response.ok` mas `content-type` inclui `text/html` ou o início do corpo contém `<!doctype html` / `<html`, classifica como `status: 'soft_404'` (evita falsos positivos em SPAs React/Vue/Next).

### 4.4 Gerador de Dorks (`src/core/services/dorks-generator.ts`)

```ts
export type DorkProvider = 'google' | 'shodan' | 'censys';

export type DorkCategory =
  | 'files-exposure'
  | 'login-admin'
  | 'subdomains-surface'
  | 'api-docs'
  | 'infra-certs';

export interface DorkEntry {
  id: string;
  provider: DorkProvider;
  category: DorkCategory;
  title: string;
  description: string;
  query: string;       // texto da dork pronto para copiar
  launchUrl: string;   // URL https:// escapada com encodeURIComponent
}

export interface DorksBundle {
  hostname: string;
  rootDomain: string;
  generatedAt: number;
  entries: DorkEntry[];
}
```

Regras obrigatórias de `DorksGenerator.generate(target: TargetContext)`:
- Função 100% pura e síncrona (não executa requisições de rede).
- Usa apenas domínios oficiais fixos:
  - Google: `https://www.google.com/search?q=<encoded>`
  - Shodan: `https://www.shodan.io/search?query=<encoded>`
  - Censys: `https://search.censys.io/search?resource=hosts&q=<encoded>`
- Sanitiza `hostname` e `rootDomain` contra aspas, espaços e caracteres de controle antes de montar a query.
- Para hosts locais/privados (`target.isLocalOrPrivate === true`), retorna `entries: []` (não faz sentido gerar dorks públicos para `localhost` ou `192.168.x.x`).

### 4.5 Estado Consolidado por Aba e Protocolo de Mensageria (`src/core/types/audit.ts`)

```ts
import type { SecurityReport } from '../engines/headers-analyzer';
import type { TechMatch } from '../engines/tech-fingerprint';
import type { ShodanHostData } from '../services/shodan-client';

export interface TabReconState {
  origin: string;
  scope: ScopeAuthorization | null;
  surface?: SurfaceReport;
  publicFiles?: PublicFilesReport;
  lastUpdated: number;
}

/** Extensão retrocompatível de TabAuditState */
export interface TabAuditState {
  tabId: number;
  navigationId: number;         // incrementa a cada troca de origin ou reload main_frame
  url: string;
  origin: string;
  ip?: string;
  statusCode: number;
  report: SecurityReport;
  technologies: TechMatch[];
  rawHeaders: Record<string, string>;
  cookieNames?: string[];       // apenas nomes de cookies, nunca valores
  osint?: ShodanHostData;
  subdomains?: string[];
  recon?: TabReconState;
  timestamp: number;
}

export type RuntimeMessage =
  | { type: 'GET_TAB_AUDIT'; tabId: number }
  | { type: 'FORCE_EXTRACT'; tabId: number }
  | { type: 'FETCH_OSINT'; tabId: number; expectedOrigin: string; ip: string }
  | { type: 'FETCH_SUBDOMAINS'; tabId: number; expectedOrigin: string; hostname: string }
  | { type: 'CONFIRM_SCOPE'; tabId: number; expectedOrigin: string }
  | { type: 'REVOKE_SCOPE'; tabId: number; expectedOrigin: string }
  | { type: 'RUN_SURFACE_EXTRACT'; tabId: number; expectedOrigin: string }
  | { type: 'CHECK_PUBLIC_FILES'; tabId: number; expectedOrigin: string };

export interface ActionResponse<T> {
  ok: boolean;
  stale?: boolean;              // true quando a aba mudou de origin durante a operação
  requiresScope?: boolean;      // true quando CHECK_PUBLIC_FILES foi chamado sem escopo
  data?: T;
  error?: string;
}
```

---

## 5. Integração da Aba `RECON` no `sidepanel.tsx` com Isolamento Estrito por `tabId`

### 5.1 Modelo de Estado Isolado no Side Panel (`src/ui/sidepanel/store/useAuditStore.ts`)

Substituímos os estados soltos (`audit`, `loadingOsint`, `osintError`, `loadingSubs`) no componente raiz por um store **Zustand** particionado por `tabId`. Trocar de aba alterna instantaneamente o ponteiro `activeTabId`, sem jamais misturar flags de carregamento, erros ou resultados entre abas.

```ts
export type SidepanelTabKey = 'tech' | 'security' | 'osint' | 'subs' | 'recon';

export interface TabPanelSlice {
  tabId: number;
  audit: TabAuditState | null;
  loadingAudit: boolean;
  loadingOsint: boolean;
  osintError: string | null;
  loadingSubs: boolean;
  loadingSurface: boolean;
  surfaceError: string | null;
  loadingPublicFiles: boolean;
  publicFilesError: string | null;
  requestSeq: number; // contador monotônico anti-race por aba
}

export interface AuditStoreState {
  activeTabId: number | null;
  activeSection: SidepanelTabKey;
  byTabId: Record<number, TabPanelSlice>;

  setActiveTabId: (tabId: number | null) => void;
  setActiveSection: (section: SidepanelTabKey) => void;
  beginRequest: (tabId: number) => number;
  setTabAudit: (tabId: number, requestSeq: number, audit: TabAuditState | null) => void;
  patchTabRecon: (
    tabId: number,
    expectedOrigin: string,
    updater: (prev: TabReconState | undefined) => TabReconState
  ) => void;
  setTabLoading: (
    tabId: number,
    field: 'loadingAudit' | 'loadingOsint' | 'loadingSubs' | 'loadingSurface' | 'loadingPublicFiles',
    value: boolean
  ) => void;
  setTabError: (
    tabId: number,
    field: 'osintError' | 'surfaceError' | 'publicFilesError',
    message: string | null
  ) => void;
  removeTab: (tabId: number) => void;
}
```

### 5.2 Regras Anti-*Stale State* nos 5 Cenários Críticos

| Cenário | Comportamento no Service Worker | Comportamento no Side Panel (`useAuditStore`) |
| :--- | :--- | :--- |
| **1. Troca de aba (`tabs.onActivated`)** | Mantém `auditCache.get(tabId)` isolado para cada aba aberta | Atualiza `activeTabId` imediatamente; lê `byTabId[newTabId]`; dispara `GET_TAB_AUDIT` (ou `FORCE_EXTRACT` se vazio) com novo `requestSeq` |
| **2. Navegação para OUTRA origem na mesma aba (`onHeadersReceived`)** | Compara `newOrigin !== existing.origin`: **zera** `ip`, `technologies`, `osint`, `subdomains`, `recon` e chama `ScopeManager.clearTab(tabId)` (revoga consentimento automaticamente); incrementa `navigationId` | `tabs.onUpdated` (filtrado para `tabId === activeTabId`) recarrega o novo `TabAuditState`; `patchTabRecon` recusa qualquer resposta cujo `expectedOrigin !== slice.audit?.origin` |
| **3. Navegação na MESMA origem (outro path / SPA)** | Preserva `scope` (vinculado à `origin`), `osint` e `subdomains`; mantém `publicFiles` se mesma `origin`; marca `surface` anterior apenas com `surface.pageUrl` para a UI sinalizar botão "Re-extrair página atual" | Exibe badge discreto se `surface.pageUrl !== audit.url`, sem descartar o escopo confirmado para a mesma `origin` |
| **4. Resposta assíncrona atrasada (troca de aba durante `fetch`)** | Antes de gravar em `auditCache`, valida `current?.origin === message.expectedOrigin`; se divergir, **não grava** e retorna `{ ok: false, stale: true }` | Ignora `response` se `response.stale === true` ou se `requestSeq < slice.requestSeq` ou se `slice.audit?.origin !== expectedOrigin` |
| **5. Fechamento de aba (`tabs.onRemoved`) / Hibernação SW** | `auditCache.delete(tabId)` + `ScopeManager.clearTab(tabId)`. Ao acordar de hibernação, `GET_TAB_AUDIT` reconstrói `scope` via `chrome.storage.session` se `origin` bater e não estiver expirado | Listener `chrome.tabs.onRemoved` chama `store.removeTab(tabId)` para evitar vazamento de memória |

```mermaid
sequenceDiagram
    participant U as Usuário (Side Panel)
    participant ST as useAuditStore (Zustand)
    participant SW as Service Worker
    participant SM as ScopeManager (session)
    participant T as Alvo (origin A)

    U->>ST: Clica "Checar Arquivos Públicos" (tabId=10, origin=A)
    ST->>SW: CHECK_PUBLIC_FILES { tabId: 10, expectedOrigin: A }
    SW->>SM: isAuthorized(10, A)?
    alt Escopo não confirmado ou expirado
        SM-->>SW: false
        SW-->>ST: { ok: false, requiresScope: true }
        ST-->>U: Destaca ScopeGuardBanner
    else Escopo válido
        SM-->>SW: true
        SW->>T: GET /robots.txt, /sitemap.xml, /.well-known/security.txt (credentials: omit, 5s)
        Note over U,SW: Usuário navega aba 10 para origin B antes da resposta
        SW->>SW: onHeadersReceived(tabId=10, origin=B) -> zera cache + revoga escopo(10)
        T-->>SW: Respostas de origin A chegam atrasadas
        SW->>SW: auditCache.get(10).origin (B) !== expectedOrigin (A)
        SW-->>ST: { ok: false, stale: true } (não polui cache de B)
        ST->>ST: Descarta resposta stale silenciosamente
    end
```

### 5.3 Encaixe Visual no `sidepanel.tsx`

- A barra `<nav>` passa de 4 para 5 botões (`TECHS`, `HEADERS`, `OSINT`, `SUBS`, `RECON`) com ícone `Radar` ou `Crosshair` do `lucide-react`.
- Como o Side Panel costuma ter largura entre `320px` e `400px`, os botões de `<nav>` devem usar `flex: 1`, `minWidth: 0`, `whiteSpace: 'nowrap'` e rótulos curtos (`TECHS`, `HDRS` ou `HEADERS`, `OSINT`, `SUBS`, `RECON`), evitando quebra de linha ou overflow horizontal.
- Dentro da aba `RECON` (`ReconTab.tsx`):
  1. **`ScopeGuardBanner`** no topo (sempre visível): exibe `origin` alvo, estado de autorização (`Passivo apenas` vs `Escopo Autorizado até HH:MM`), checkbox de declaração de autorização expressa e botão `Confirmar Escopo` / `Revogar`.
  2. **Sub-abas internas ou acordeões compactos** para manter leitura limpa em 360px:
     - **Superfície (DOM):** botão 1-clique `Extrair Superfície` (funciona em modo passivo) + filtros por tipo (`Links`, `E-mails`, `Endpoints JS`) + copiar lista.
     - **Arquivos Públicos:** botão 1-clique `Checar Arquivos` (desabilitado com tooltip claro enquanto escopo não estiver confirmado) + 3 cards (`robots.txt`, `sitemap.xml`, `security.txt`) com badge de status (`Encontrado`, `Ausente`, `Soft-404`, `Redirect Externo`, `Timeout`), destaques parseados e preview expansível em `<pre>`.
     - **Dorks (OSINT):** gerado instantaneamente via `DorksGenerator.generate(target)` para Google, Shodan e Censys; cada card tem botão `Copiar` e `Abrir` (abre em nova aba controlada pelo usuário; nenhum tráfego automático).
  3. **Aviso de página não auditável:** quando `TargetValidator.parseTarget(audit.url)` retornar `null` (ex.: `chrome://settings`, `about:blank`), `ReconTab` mostra estado vazio informativo e desabilita todos os botões.

---

## 6. Estratégia Brownfield para Evolução do `src/core/engines/tech-fingerprint.ts`

### 6.1 Diagnóstico do Arquivo Real (`tech-fingerprint.ts`, 439 linhas)

A análise linha a linha revelou 6 limitações que podem ser resolvidas de forma **100% aditiva e retrocompatível**:

1. **`inlinePatterns` já é coletado, mas nunca avaliado:** `service-worker.ts:94` coleta `inlinePatterns` (até 1000 chars por `<script>` inline) e o inclui em `PageProbePayload`, porém `TechFingerprintEngine.analyze()` (`tech-fingerprint.ts:370-427`) não possui o passo de verificação para `inlinePatterns`.
2. **Short-circuit impede confiança real:** o encadeamento `if (!isMatch && ...)` interrompe no primeiro sinal, travando `confidence: 100` (`tech-fingerprint.ts:362`) mesmo quando a detecção veio de uma heurística fraca (ex.: `domFlags.vueAttr` que verifica `#app`, ou `set-cookie: csrftoken`).
3. **Catálogo monolítico e `TechRule` privado:** todas as 37 regras vivem no mesmo arquivo de 439 linhas e `interface TechRule` não é exportada.
4. **`implies` é de passagem única (`tech-fingerprint.ts:431`):** cadeias transitivas (`A -> B -> C`) não se propagam e não há guarda contra ciclos.
5. **Ausência de `cookieNames` sanitizado:** hoje regras de backend (`PHP`, `ASP.NET`, `Python / Django`) inspecionam `headers['set-cookie']`, que perde cookies quando há múltiplos cabeçalhos `Set-Cookie` e expõe valores sensíveis em `rawHeaders`.
6. **Sem ponto de extensão para sinais auxiliares:** evoluções futuras (ex.: correlacionar `robots.txt` com `/wp-admin/` ou `X-Generator` / novos cabeçalhos) exigiriam alterar o miolo monolítico.

### 6.2 Garantia de Compatibilidade Retroativa

Os contratos públicos existentes **não sofrem nenhuma quebra**:

```ts
// PERMANECEM 100% COMPATÍVEIS:
export type TechCategory =
  | 'Framework JavaScript'
  | 'UI & Estilos'
  | 'CMS & Plataformas'
  | 'Build & Ferramental'
  | 'Web Servers & CDN'
  | 'Analytics & Tags'
  | 'Backend & Linguagens'
  | 'Bibliotecas & Utilitários'
  | 'Protocolos & Otimizações'
  | 'Marketing & Suporte'
  | 'Segurança & WAF'; // aditivo (opcional para novas regras)

export type TechEvidenceSource =
  | 'dom'
  | 'runtime'
  | 'script'
  | 'link'
  | 'url'
  | 'header'
  | 'meta'
  | 'inline'
  | 'cookie'
  | 'implied';

export interface TechEvidence {
  source: TechEvidenceSource;
  detail: string;
  weight: number;
}

export interface TechMatch {
  name: string;
  category: TechCategory;
  version?: string;
  confidence: number;              // 0..100 (ponderado; preserva exibição existente)
  vulnerabilities: Vulnerability[];
  evidence?: TechEvidence[];       // NOVO campo opcional (aditivo)
}

export interface PageProbePayload {
  metaTags: Record<string, string>;
  scriptSrcs: string[];
  linkHrefs: string[];
  domFlags: Record<string, boolean>;
  runtimeVars: Record<string, string | boolean | undefined>;
  inlinePatterns: string[];
  cookieNames?: string[];          // NOVO campo opcional (somente nomes, nunca valores)
}
```

### 6.3 Estrutura Modular de Regras e Pontos de Extensão

```text
src/core/engines/
├── tech-fingerprint.ts           # Fachada pública retrocompatível + motor de avaliação
└── fingerprints/
    ├── types.ts                  # TechRule (exportada), TechEvidence, TechAnalyzeOptions
    ├── legacy-catalog.ts         # 37 regras atuais preservadas integralmente
    ├── extended-rules.ts         # Novas assinaturas (WAF/CDN, SaaS, inlinePatterns, cookies)
    └── index.ts                  # DEFAULT_TECH_CATALOG = [...LEGACY_RULES, ...EXTENDED_RULES]
```

Nova assinatura retrocompatível de `TechRule` e `TechFingerprintEngine.analyze`:

```ts
export interface TechRule {
  name: string;
  category: TechCategory;
  domFlags?: string[];
  scripts?: RegExp[];
  links?: RegExp[];
  headers?: Record<string, RegExp>;
  runtimeKeys?: string[];
  url?: RegExp;
  meta?: Record<string, RegExp>;
  inlinePatterns?: RegExp[];       // NOVO: ativa sinal já coletado pelo SW
  cookieNames?: RegExp[];          // NOVO: casado contra nomes sanitizados de Set-Cookie
  implies?: string[];
  excludes?: string[];             // NOVO: evita conflitos conhecidos
  minConfidence?: number;          // NOVO: padrão 50 (preserva 100% dos matches atuais)
  versionExtractor?: (probe: PageProbePayload, headers: Record<string, string>) => string | undefined;
}

export interface TechAnalyzeOptions {
  extraRules?: TechRule[];         // Ponto de extensão sem alterar o motor
  includeEvidence?: boolean;       // padrão: true
}

export class TechFingerprintEngine {
  public static analyze(
    probe: PageProbePayload,
    headers: Record<string, string>,
    pageUrl: string = '',
    options?: TechAnalyzeOptions
  ): TechMatch[];
}
```

### 6.4 Pesos de Confiança e Resolução Transitiva de `implies`

- **Pesos base por fonte (somados até o teto `100`):**
  - `runtime`: `90`, `header`: `85`, `meta`: `85`, `script`: `75`, `dom`: `65`, `link`: `60`, `inline`: `55`, `cookie`: `55`, `url`: `50`.
  - Como `minConfidence` padrão é `50`, **qualquer uma das 37 regras atuais que disparava com um único sinal continua disparando** (zero regressão), mas agora múltiplas evidências elevam `confidence` para `100` e permitem à UI futura exibir "como foi detectado".
- **Resolução transitiva segura de `implies`:** usar fila (BFS) + `Set<string>` de nomes já processados para suportar cadeias (`A -> B -> C`) sem risco de recursão infinita.
- **Preservação de `CVEScanner`:** `CVEScanner.scan(name, version)` permanece inalterado; nomes canônicos das tecnologias com CVEs (`jQuery`, `Bootstrap`, `Vue.js`, `WordPress`) **não podem ser renomeados**.
- **Sanitização de `Set-Cookie` no `service-worker.ts`:** ao iterar `details.responseHeaders`, extrair apenas o nome antes do primeiro `=` de cada header `set-cookie` para `cookieNames: string[]` (ex.: `PHPSESSID`, `csrftoken`), evitando sobrescrita e removendo valores sensíveis do `rawHeaders` armazenado.

---

## 7. Segurança por Design e Privacidade

| Risco | Mitigação Arquitetural Obrigatória |
| :--- | :--- |
| **Escopo não autorizado (tráfego ativo indevido)** | `PublicFilesChecker` (e futuros presets da ponte local) exigem `ScopeAuthorization` válida no `ScopeManager` para o par exato `(tabId, origin)`; validado no **Service Worker** (nunca só na UI). |
| **Vazamento de consentimento entre sites** | Qualquer mudança de `origin` na aba ou fechamento de aba revoga o escopo automaticamente; armazenamento apenas em `chrome.storage.session` com TTL de 30 min (zero persistência após fechar navegador). |
| **Vazamento de sessão/autenticação em recon** | `PublicFilesChecker` usa estritamente `credentials: 'omit'` e `cache: 'no-store'`. |
| **SSRF / Path traversal / Redirect malicioso** | Allowlist fechada de 3 paths fixos no `origin` da aba; validação de `http:`/`https:`; redirecionamentos cross-origin são sinalizados sem expor corpo externo. |
| **Exhaustão de memória / Travamento de aba** | Limites rígidos de coleta no `ISOLATED` world + leitura por stream limitada a `128 KB` + timeout `AbortController` de `5000 ms` por arquivo. |
| **XSS / Prototype pollution pela página alvo** | `collectSurfaceSnapshot` roda em `world: 'ISOLATED'`; UI renderiza previews exclusivamente como texto plano (`<pre>{preview}</pre>`), sem `dangerouslySetInnerHTML`; abertura de dorks valida prefixo `https://` permitido. |
| **Exposição de cookies sensíveis no cache** | `service-worker.ts` extrai apenas nomes de cookie (`cookieNames`) e não persiste valores de `set-cookie` no estado da aba. |
| **Ferramentas invasivas / Dependência externa** | Proibição estrita de `sqlmap`, `wapiti`, `zaproxy`, exploits, força bruta ou DoS. Ponte local `127.0.0.1` fora do caminho padrão (`enabled: false`). |

---

## 8. Plano de Execução da Onda 2 e Critérios de Aceite

### 8.1 Sequência Recomendada (Após Validação da Onda 1)

1. **Liberação de escrita** no repositório `/home/bruno/OpenBotDocker/panoptes` e cópia de `01-CATALOGO-PRESETS-RECON.md` e `02-ARQUITETURA-FASE5.md` para `docs/`.
2. **Alinhamento final de catálogo:** cruzar as queries de `DorksGenerator` e textos do `ScopeGuardBanner` com `docs/01-CATALOGO-PRESETS-RECON.md` (produzido por `@Pentest-Tooling-Architect`).
3. **Execução paralela limpa (zero arquivos em comum):**
   - `@Recon-Engine-Dev`: cria `src/core/types/audit.ts`, `src/core/utils/target-validator.ts`, `surface-extractor.ts`, `public-files-checker.ts`, `dorks-generator.ts`, `scope-manager.ts`, modulariza `tech-fingerprint.ts` e atualiza `service-worker.ts`.
   - `@Front-Pleno`: cria `useAuditStore.ts`, os componentes em `src/ui/sidepanel/components/recon/` e integra a aba `RECON` no `sidepanel.tsx`.
4. **Validação obrigatória pós-código:**
   - `npm run build` (`tsc && vite build`) com **0 erros** e **0 warnings críticos**.
   - **Checklist de regressão manual (QA):**
     - Alternar rapidamente entre 2 abas (`site A` e `site B`) durante `CHECK_PUBLIC_FILES` e `FETCH_SUBDOMAINS`: zero mistura de dados.
     - Navegar na mesma aba de `site A` (com escopo confirmado) para `site B`: escopo de `site A` é revogado imediatamente e painel zera dados antigos.
     - Testar site SPA com fallback HTML `200 OK` para `/robots.txt`: classificado como `soft_404`, nunca como `found`.
     - Testar página restrita (`chrome://extensions`): aba `RECON` exibe aviso limpo sem erro no console.
     - Conferir que as 37 assinaturas existentes do `TechFingerprintEngine` (ex.: React, WordPress, Cloudflare, jQuery + CVE) continuam detectando normalmente.
