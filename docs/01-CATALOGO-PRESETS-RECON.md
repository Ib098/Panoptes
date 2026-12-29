# 01 — Catálogo de Presets de Reconhecimento "1-Clique" (Fase V — Panoptes)

> **Status:** Especificação de Onda 1 (Somente Leitura no código-fonte — aguardando validação para Onda 2)  
> **Destino no repositório:** `docs/01-CATALOGO-PRESETS-RECON.md` (salvo temporariamente em `/var/lib/openbot/OpenBot/Shared/panoptes/docs/01-CATALOGO-PRESETS-RECON.md` enquanto `/home/bruno/OpenBotDocker/panoptes` estiver somente leitura)  
> **Escopo:** Auditoria defensiva e reconhecimento passivo/controlado em alvos autorizados  
> **Compatibilidade:** Extensão Manifest V3 (Chrome, Brave, Edge) — Windows, Linux e macOS

---

## 1. Visão Geral e Princípios de Arquitetura

A Fase V evolui o **Panoptes** com uma suíte de reconhecimento **aponte e clique** na aba `RECON` do Side Panel, respeitando duas diretrizes inegociáveis do produto:

1. **100% Extensão Primeiro (Nativo no Navegador):** Todo o fluxo prioritário funciona direto no navegador em Windows, Linux e macOS, sem Docker, sem binários externos e sem servidor local.
2. **Ponte Local Opcional (`127.0.0.1`):** Desligada por padrão nas configurações. Serve exclusivamente como extensão futura para acionar ferramentas locais de linha de comando (`nmap`, `whatweb`, `whois`, `dig`, `curl`) por meio de **catálogo fechado de presets**, **array de argumentos** (`shell: false`), validação estrita de alvo e consentimento explícito de escopo.

### Comparativo entre Modos de Execução

| Critério | Módulo Nativo (Navegador) | Ponte Local Opcional (`127.0.0.1`) |
| :--- | :---: | :---: |
| Funciona sem instalar nada externo | ✓ | — |
| Compatível com Windows, Linux e macOS out-of-the-box | ✓ | — |
| Ativo por padrão na extensão | ✓ | — |
| Requer confirmação de escopo antes de ações ativas | ✓ | ✓ |
| Isolamento estrito de resultados por `tabId` | ✓ | ✓ |
| Permite comandos arbitrários de shell | — | — |
| Permite exploits, força bruta agressiva ou DoS | — | — |

### Regras Transversais Obrigatórias

- **Isolamento por `tabId`:** Nenhum resultado de reconhecimento pode vazar entre abas. Cada execução carrega `tabId` e `origin` (esquema + host + porta) no pedido e descarta respostas se a aba tiver navegado para outra origem (*anti-stale state*).
- **Apenas alvos HTTP/HTTPS públicos ou explicitamente autorizados:** Esquemas internos do navegador (`chrome://`, `edge://`, `brave://`, `chrome-extension://`, `about:`, `file://`, `view-source:`, `data:`, `javascript:`) são bloqueados automaticamente na UI e no Service Worker.
- **Zero automação abusiva:** Não fazer *crawling* recursivo, *fuzzing* de diretórios, força bruta de credenciais ou scraping automatizado de buscadores (Google/Shodan/Censys).

---

## 2. Parte I — Módulos Nativos do Navegador (Prioridade)

Todos os presets abaixo operam 100% com APIs Manifest V3 já declaradas no `manifest.json` (`activeTab`, `tabs`, `scripting`, `storage`, `sidePanel` e `host_permissions`), sem dependências externas.

### Resumo dos Presets Nativos

| ID | Módulo | Nome do Botão (UI) | Origem / API | Nível de Confirmação | Timeout | Limite de Saída |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `NAT-01` | Extrator de Superfície | **Extrair Links e E-mails** | `chrome.scripting` (DOM da aba) | Nível 0 (Passivo local) | `4.000 ms` | 500 links, 100 e-mails, 256 KB |
| `NAT-02` | Extrator de Superfície | **Mapear Endpoints JS** | `chrome.scripting` + `fetch` (mesma origem) | Nível 1 (Escopo confirmado) | `12.000 ms` total / `3.000 ms` por arquivo | Até 15 scripts, 512 KB/arquivo, 300 endpoints |
| `NAT-03` | Arquivos Públicos | **Checar `robots.txt`** | `fetch` no Service Worker | Nível 1 (Escopo confirmado) | `5.000 ms` | 128 KB / 500 regras |
| `NAT-04` | Arquivos Públicos | **Checar `sitemap.xml`** | `fetch` + parser XML seguro | Nível 1 (Escopo confirmado) | `6.000 ms` | 512 KB / 500 URLs exibidas |
| `NAT-05` | Arquivos Públicos | **Checar `security.txt`** | `fetch` (RFC 9116) | Nível 1 (Escopo confirmado) | `5.000 ms` | 32 KB / 50 diretivas |
| `NAT-06` | Arquivos Públicos (Combo) | **Auditar Arquivos Públicos (1-Clique)** | Orquestrador `NAT-03` + `NAT-04` + `NAT-05` | Nível 1 (Escopo confirmado) | `8.000 ms` global | Soma controlada dos 3 presets |
| `NAT-07` | Dorks Automatizados | **Dorks Google (Domínio)** | `chrome.tabs.create` (passivo) | Nível 0 (Passivo externo) | Imediato (abertura de aba) | 1 aba por clique (máx. 1 query/clique) |
| `NAT-08` | Dorks Automatizados | **Dorks Shodan (Domínio/IP)** | `chrome.tabs.create` (passivo) | Nível 0 (Passivo externo) | Imediato (abertura de aba) | 1 aba por clique |
| `NAT-09` | Dorks Automatizados | **Dorks Censys (Domínio/IP)** | `chrome.tabs.create` (passivo) | Nível 0 (Passivo externo) | Imediato (abertura de aba) | 1 aba por clique |

---

### 2.1 Módulo A — Extrator de Superfície (Links, E-mails Expostos e Endpoints JS)

#### Preset `NAT-01` — Extração Passiva de DOM (Links, Formulários e E-mails)
- **Ferramenta / Origem:** Engine nativa do navegador (`surface-extractor`) via `chrome.scripting.executeScript` em `ISOLATED` world (sem tocar objetos globais da página nem enviar tráfego extra à rede).
- **Nome do Botão:** `Extrair Links e E-mails`
- **Objetivo simples:** Coleta, a partir da página já carregada na aba ativa, todos os links internos e externos, ações de formulários (`<form action>`) e endereços de e-mail expostos no HTML/texto visível, sem disparar novas requisições ao servidor.
- **Comando / Contrato de Ação (sem shell):**
  ```json
  {
    "action": "RECON_EXTRACT_DOM_SURFACE",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "expectedOrigin": "<NORMALIZED_ORIGIN>",
      "collect": ["links", "forms", "emails", "inlineJsEndpoints"],
      "maxDomTextChars": 200000
    }
  }
  ```
- **Timeout:** `4.000 ms` (abortado se o DOM for excessivamente grande).
- **Limite de Saída:**
  - Máximo de `500` links deduplicados (priorizando mesma origem e subdomínios);
  - Máximo de `100` e-mails deduplicados;
  - Máximo de `150` endpoints encontrados em `<script>` inline;
  - Payload máximo serializado: `256 KB` (com flag `truncated: true` e contador `totalFound`).
- **Confirmação de Escopo:** **Nível 0 (Passivo local)** — lê apenas o conteúdo já recebido pelo navegador; exibe banner indicando o domínio auditado e registra o `tabId`.
- **Regras de Filtragem e Qualidade:**
  - **Links:** Normalizar via `new URL(href, document.baseURI)`. Ignorar `javascript:`, `mailto:` (encaminhar para extrator de e-mail), `tel:` e âncoras vazias (`#`). Classificar cada link como `internal` (mesma origem), `subdomain` (mesmo domínio raiz) ou `external`.
  - **E-mails:** Regex conservadora `[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}`. Excluir falsos positivos comuns de assets (`.png`, `.jpg`, `.jpeg`, `.webp`, `.svg`, `.gif`, `.css`, `.js`, `.woff2`, `@2x`, `@3x`, `example.com` sinalizado como exemplo). Decodificar `mailto:` e entidades HTML simples (`&#64;`).
  - **Endpoints inline:** Extrair literais de rota relativos (`/api/...`, `/v1/...`, `/graphql`, `/auth/...`, `.json`) e URLs `http(s)://` dentro de `<script>` inline limitados a 50 KB por bloco.
- **Parser para UI:**
  ```ts
  interface DomSurfaceResult {
    tabId: number;
    origin: string;
    capturedAt: number;
    links: {
      internal: string[];
      subdomain: string[];
      external: string[];
      forms: Array<{ action: string; method: string }>;
    };
    emails: Array<{ value: string; source: 'mailto' | 'text' | 'attribute' }>;
    inlineEndpoints: Array<{ path: string; kind: 'api' | 'graphql' | 'route' | 'url' }>;
    stats: { totalLinks: number; totalEmails: number; totalEndpoints: number; truncated: boolean };
  }
  ```
  - **Renderização no Side Panel:** Cards colapsáveis com contadores (`Internos`, `Subdomínios`, `Externos`, `E-mails`, `Rotas Inline`), filtro de busca rápida, botão "Copiar lista" e badge de aviso quando `truncated === true`.

---

#### Preset `NAT-02` — Extrator de Endpoints em Arquivos JS (Mesma Origem)
- **Ferramenta / Origem:** Engine nativa (`surface-extractor`) combinando lista de `<script src>` da aba ativa com `fetch(..., { method: 'GET', credentials: 'omit' })` controlado no Service Worker.
- **Nome do Botão:** `Mapear Endpoints JS`
- **Objetivo simples:** Baixa somente os arquivos JavaScript públicos da mesma origem já referenciados pela página atual para descobrir rotas de API (`/api/`, `/v1/`, `/graphql`) e URLs de serviços consumidos pelo frontend.
- **Comando / Contrato de Ação (sem shell):**
  ```json
  {
    "action": "RECON_EXTRACT_JS_ENDPOINTS",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "expectedOrigin": "<NORMALIZED_ORIGIN>",
      "sameOriginOnly": true,
      "maxScripts": 15,
      "maxBytesPerScript": 524288,
      "concurrency": 3,
      "scopeConfirmationId": "<UUID>"
    }
  }
  ```
- **Timeout:** `3.000 ms` por script via `AbortController`; timeout global de `12.000 ms`.
- **Limite de Saída:**
  - Máximo de `15` scripts JS inspecionados (priorizando bundles da aplicação; ignora CDNs conhecidas de terceiros como Google Analytics, Cloudflare Insights, Sentry, Stripe, jQuery CDN);
  - Leitura máxima de `512 KB` por arquivo (truncamento seguro via `ReadableStream`);
  - Máximo de `300` endpoints únicos retornados à UI (`256 KB` máximo).
- **Confirmação de Escopo:** **Nível 1 (Escopo confirmado obrigatório)** — gera requisições HTTP adicionais (mesmo que leves e GET-only).
- **Travas de Segurança Específicas:**
  - `credentials: 'omit'` por padrão para não reutilizar cookies de sessão em requisições extras sem necessidade;
  - `sameOriginOnly: true` por padrão (evita varrer terceiros fora de escopo);
  - Nunca executar (`eval`/`Function`) conteúdo dos scripts baixados; análise estritamente por expressões regulares lineares (sem backtracking catastrófico / ReDoS).
- **Parser para UI:**
  ```ts
  interface JsEndpointFinding {
    endpoint: string;
    category: 'api' | 'graphql' | 'websocket' | 'auth' | 'static-json' | 'external-host';
    sourceScript: string;
    occurrences: number;
  }
  interface JsEndpointsResult {
    tabId: number;
    origin: string;
    scannedScripts: number;
    skippedScripts: number;
    findings: JsEndpointFinding[];
    truncated: boolean;
    durationMs: number;
  }
  ```
  - **Renderização no Side Panel:** Tabela agrupada por categoria (`API`, `GraphQL`, `Auth`, `WebSocket`, `Hosts Externos`) mostrando o arquivo de origem em tooltip e botão para copiar endpoint.

---

### 2.2 Módulo B — Checagem 1-Clique de Arquivos Públicos

> **Nota defensiva:** Este módulo consulta exclusivamente 3 caminhos padronizados e públicos (`robots.txt`, `sitemap.xml`, `/.well-known/security.txt`). Não realiza wordlist, enumeração de diretórios ocultos nem força bruta de rotas.

#### Preset `NAT-03` — Auditoria de `robots.txt`
- **Ferramenta / Origem:** Serviço nativo (`public-files-checker`) via `fetch` no Service Worker.
- **Nome do Botão:** `Checar robots.txt`
- **Objetivo simples:** Verifica se o domínio publica `/robots.txt`, lista diretivas `Disallow`, `Allow` e referências a `Sitemap`, destacando áreas administrativas ou caminhos sensíveis declarados publicamente.
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_CHECK_PUBLIC_FILE",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "origin": "<NORMALIZED_ORIGIN>",
      "file": "robots.txt",
      "path": "/robots.txt",
      "method": "GET",
      "redirect": "follow",
      "maxRedirects": 3,
      "scopeConfirmationId": "<UUID>"
    }
  }
  ```
- **Timeout:** `5.000 ms` (`AbortController`).
- **Limite de Saída:** Leitura máxima de `128 KB`, até `500` diretivas parseadas e prévia bruta limitada a `8 KB`.
- **Confirmação de Escopo:** **Nível 1 (Escopo confirmado obrigatório)**.
- **Parser para UI:**
  - Valida status HTTP (`200`) e `Content-Type` (`text/plain`; se retornar `text/html`, marca como `soft404: true` para evitar falso positivo de SPA fallback).
  - Extrai `{ status, contentType, soft404, userAgents: string[], disallow: string[], allow: string[], sitemaps: string[], interestingPaths: string[], rawPreview: string }`.
  - **UI:** Badge de status (`Encontrado` / `Ausente 404` / `Falso Positivo HTML`), chips com `Disallow` destacados (ex.: `/admin`, `/backup`, `/internal`, `/api`), links clicáveis para sitemaps encontrados e visualizador colapsável do texto bruto.

---

#### Preset `NAT-04` — Auditoria de `sitemap.xml`
- **Ferramenta / Origem:** Serviço nativo (`public-files-checker`) via `fetch` no Service Worker + parser XML seguro (sem avaliação de DTD/entidades externas).
- **Nome do Botão:** `Checar sitemap.xml`
- **Objetivo simples:** Verifica a existência de `/sitemap.xml` (ou sitemaps declarados no `robots.txt`), contabiliza URLs mapeadas e identifica se há índice de sub-sitemaps (`<sitemapindex>`).
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_CHECK_PUBLIC_FILE",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "origin": "<NORMALIZED_ORIGIN>",
      "file": "sitemap.xml",
      "path": "/sitemap.xml",
      "method": "GET",
      "maxRedirects": 3,
      "scopeConfirmationId": "<UUID>"
    }
  }
  ```
- **Timeout:** `6.000 ms`.
- **Limite de Saída:** Leitura máxima de `512 KB`; exibe até `500` URLs/sub-sitemaps na UI (informando contagem total encontrada no trecho lido e `truncated: true` se exceder). Não faz download recursivo automático de todos os sub-sitemaps.
- **Confirmação de Escopo:** **Nível 1 (Escopo confirmado obrigatório)**.
- **Parser para UI:**
  - Valida estrutura XML (`<urlset>` ou `<sitemapindex>`) sem executar scripts; detecta `soft404` caso retorne HTML.
  - Extrai `{ status, kind: 'urlset' | 'sitemapindex' | 'invalid' | 'missing', totalUrls: number, sampleUrls: Array<{ loc: string; lastmod?: string }>, childSitemaps: string[], truncated: boolean }`.
  - **UI:** Resumo com tipo do sitemap, total de URLs mapeadas, filtro rápido de caminhos e lista paginada/rolável com botão de copiar.

---

#### Preset `NAT-05` — Auditoria de `/.well-known/security.txt` (RFC 9116)
- **Ferramenta / Origem:** Serviço nativo (`public-files-checker`) via `fetch` no Service Worker.
- **Nome do Botão:** `Checar security.txt`
- **Objetivo simples:** Verifica se a organização publica a política de divulgação responsável de vulnerabilidades (`/.well-known/security.txt`, com fallback automático para `/security.txt` em caso de 404), avaliando contatos e data de expiração.
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_CHECK_PUBLIC_FILE",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "origin": "<NORMALIZED_ORIGIN>",
      "file": "security.txt",
      "paths": ["/.well-known/security.txt", "/security.txt"],
      "method": "GET",
      "maxRedirects": 3,
      "scopeConfirmationId": "<UUID>"
    }
  }
  ```
- **Timeout:** `5.000 ms` por tentativa (máx. 2 requisições: primária + fallback).
- **Limite de Saída:** Leitura máxima de `32 KB` e até `50` diretivas chave-valor.
- **Confirmação de Escopo:** **Nível 1 (Escopo confirmado obrigatório)**.
- **Parser para UI:**
  - Valida conformidade básica com RFC 9116: extrai `Contact`, `Expires`, `Encryption`, `Acknowledgments`, `Preferred-Languages`, `Canonical`, `Policy`, `Hiring`, além de detectar bloco de assinatura PGP (`-----BEGIN PGP SIGNED MESSAGE-----`).
  - Calcula `isExpired` comparando `Expires` com a data atual e sinaliza `missingRequiredFields` se faltar `Contact` ou `Expires`.
  - **UI:** Card de conformidade defensiva (`Válido`, `Expirado`, `Incompleto` ou `Ausente`), lista de contatos clicáveis (`mailto:` / `https:`) e alerta visual caso o arquivo esteja vencido ou fora de `/.well-known/`.

---

#### Preset `NAT-06` — Combo "Auditar Arquivos Públicos (1-Clique)"
- **Ferramenta / Origem:** Orquestrador nativo de `NAT-03`, `NAT-04` e `NAT-05` em paralelo (`Promise.allSettled`).
- **Nome do Botão:** `Auditar Arquivos Públicos`
- **Objetivo simples:** Executa em um único clique a checagem simultânea de `robots.txt`, `sitemap.xml` e `security.txt` do domínio ativo (no máximo 4 requisições GET leves no total).
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_CHECK_ALL_PUBLIC_FILES",
    "args": {
      "tabId": "<ACTIVE_TAB_ID>",
      "origin": "<NORMALIZED_ORIGIN>",
      "targets": ["robots.txt", "sitemap.xml", "security.txt"],
      "scopeConfirmationId": "<UUID>"
    }
  }
  ```
- **Timeout:** `8.000 ms` global.
- **Limite de Saída:** Agregado controlado dos 3 presets (`<= 672 KB` brutos lidos no máximo).
- **Confirmação de Escopo:** **Nível 1 (Escopo confirmado obrigatório)** — uma única confirmação cobre o combo para a origem ativa.
- **Parser para UI:** Matriz compacta de 3 linhas (status HTTP, achados principais e expansão individual de cada arquivo).

---

### 2.3 Módulo C — Dorks Automatizados (Google, Shodan e Censys)

> **Princípio de conformidade:** Os Dorks **nunca** fazem scraping automatizado em segundo plano. Cada botão monta a consulta sanitizada para o domínio/IP da aba ativa e abre uma nova aba sob ação explícita do usuário (`chrome.tabs.create`), evitando bloqueios anti-bot e CAPTCHAs.

#### Regras de Sanitização para Dorks
- Extrair `hostname` (e `rootDomain` usando a mesma lógica de TLDs compostos como `.com.br`, `.gov.br`, `.co.uk`) diretamente da URL validada da aba ativa.
- Validar `hostname` estritamente contra regex RFC (apenas `a-z0-9.-`, sem espaços, aspas ou operadores).
- Aplicar `encodeURIComponent(query)` em todas as consultas antes de compor a URL final.
- Sempre abrir em nova aba sem injetar scripts nem compartilhar referer (`chrome.tabs.create({ url, active: true })`).

#### Preset `NAT-07` — Dorks Google (Catálogo de Consultas Defensivas)
- **Ferramenta / Origem:** Google Search (passivo, abertura via `chrome.tabs.create`).
- **Nome do Botão:** Grupo `Dorks Google` com botões individuais 1-clique (e botão "Copiar Dork"):
  1. `Documentos Públicos` → `site:<DOMAIN> (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)`
  2. `Arquivos de Configuração / Logs` → `site:<DOMAIN> (filetype:xml OR filetype:json OR filetype:log OR filetype:txt OR filetype:env)`
  3. `Listagem de Diretórios` → `site:<DOMAIN> intitle:"index of"`
  4. `Portais e Painéis Expostos` → `site:<DOMAIN> (inurl:login OR inurl:admin OR inurl:portal OR inurl:dashboard)`
  5. `Subdomínios Indexados` → `site:*.<ROOT_DOMAIN> -www.<ROOT_DOMAIN>`
  6. `Erros e Stack Traces` → `site:<DOMAIN> ("Fatal error" OR "Warning:" OR "Stack trace" OR "SQL syntax")`
- **Objetivo simples:** Identifica arquivos, painéis, listagens ou mensagens de erro já indexadas publicamente no Google que podem representar exposição indesejada de dados.
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_OPEN_DORK",
    "args": {
      "provider": "google",
      "templateId": "docs | configs | dirlist | panels | subdomains | errors",
      "domain": "<VALIDATED_DOMAIN>",
      "url": "https://www.google.com/search?q=<URL_ENCODED_QUERY>"
    }
  }
  ```
- **Timeout:** N/A (ação instantânea de abertura de aba).
- **Limite de Saída:** 1 aba aberta por clique (proibido abrir "todos os 6 dorks de uma vez" para evitar spam de abas e bloqueio do buscador).
- **Confirmação de Escopo:** **Nível 0 (Passivo externo)** — consulta índice público de terceiros, sem enviar pacotes ao alvo. Ainda assim exibe o domínio alvo antes do clique.
- **Parser para UI:** Lista de cartões com rótulo amigável, prévia da query gerada em fonte monoespaçada, botão `Abrir` e botão `Copiar`.

---

#### Preset `NAT-08` — Dorks Shodan (Domínio, Certificado SSL e IP)
- **Ferramenta / Origem:** Shodan Web Search (complementa o `shodan-client.ts` / InternetDB já existente no Panoptes).
- **Nome do Botão:** Grupo `Dorks Shodan`:
  1. `Shodan por Hostname` → `hostname:"<DOMAIN>"`
  2. `Shodan por Certificado SSL` → `ssl.cert.subject.cn:"<ROOT_DOMAIN>"`
  3. `Shodan por IP de Borda` *(habilitado quando `audit.ip` estiver disponível)* → `ip:"<VALIDATED_IP>"`
- **Objetivo simples:** Abre consultas direcionadas no Shodan para localizar serviços expostos, portas abertas e certificados vinculados ao domínio ou IP observado na aba.
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_OPEN_DORK",
    "args": {
      "provider": "shodan",
      "templateId": "hostname | ssl_cn | host_ip",
      "target": "<VALIDATED_DOMAIN_OR_IP>",
      "url": "https://www.shodan.io/search?query=<URL_ENCODED_QUERY>"
    }
  }
  ```
- **Timeout:** N/A (abertura de aba).
- **Limite de Saída:** 1 aba aberta por clique.
- **Confirmação de Escopo:** **Nível 0 (Passivo externo)**.
- **Parser para UI:** Botões compactos com prévia da query e indicador visual se o IP de borda já foi capturado pelo `service-worker.ts`.

---

#### Preset `NAT-09` — Dorks Censys (Hosts e Certificados)
- **Ferramenta / Origem:** Censys Search (passivo, abertura via `chrome.tabs.create`).
- **Nome do Botão:** Grupo `Dorks Censys`:
  1. `Censys Hosts (Domínio)` → `https://search.censys.io/search?resource=hosts&q=<URL_ENCODED_DOMAIN>`
  2. `Censys Certificados (CT)` → `https://search.censys.io/certificates?q=<URL_ENCODED_CERT_QUERY>` (`names: "<ROOT_DOMAIN>"`)
  3. `Censys Host por IP` *(quando `audit.ip` disponível)* → `https://search.censys.io/hosts/<VALIDATED_IP>`
- **Objetivo simples:** Consulta infraestrutura, serviços TLS e certificados públicos indexados pelo Censys para cruzar exposição externa do domínio ativo.
- **Comando / Contrato de Ação:**
  ```json
  {
    "action": "RECON_OPEN_DORK",
    "args": {
      "provider": "censys",
      "templateId": "hosts_domain | certs_root | host_ip",
      "target": "<VALIDATED_DOMAIN_OR_IP>",
      "url": "<CONSTRUCTED_CENSYS_URL>"
    }
  }
  ```
- **Timeout:** N/A (abertura de aba).
- **Limite de Saída:** 1 aba aberta por clique.
- **Confirmação de Escopo:** **Nível 0 (Passivo externo)**.
- **Parser para UI:** Cartões com badge `Passivo`, prévia da consulta e botão de abertura externa.

---

### 2.4 Módulo D — Painel de Confirmação de Escopo Autorizado (UX, Guardrails e Consentimento)

Para impedir varreduras acidentais em sites de terceiros durante a navegação comum, toda ação que envia requisições adicionais ao alvo (Nível 1) ou aciona a Ponte Local (Nível 2) exige passagem pelo **Gate de Confirmação de Escopo Autorizado**.

#### Níveis de Confirmação

| Nível | Tipo de Ação | Exemplos | Exigência UX |
| :--- | :--- | :--- | :--- |
| **Nível 0** | Passivo local ou busca externa | `NAT-01` (DOM local), `NAT-07..09` (Dorks) | Sem bloqueio modal; exibe barra informativa com o domínio ativo. |
| **Nível 1** | Requisições HTTP leves no navegador | `NAT-02` (JS mesma origem), `NAT-03..06` (arquivos públicos) | Painel de Confirmação de Escopo obrigatório (1 vez por `origin` + `tabId`, TTL de 30 min). |
| **Nível 2** | Ponte Local (`127.0.0.1`) | `BRG-01..05` (`nmap`, `whatweb`, `whois`, `dig`, `curl`) | Confirmação explícita revalidada com prévia dos argumentos exatos, timeout e escopo; exige Ponte habilitada + token local ativo. |

#### Fluxo UX de Consentimento e Isolamento por `tabId`

```mermaid
flowchart TD
    A["Usuário clica em Preset na aba RECON"] --> B{"Alvo HTTP/HTTPS válido?"}
    B -- "Não (chrome://, file://, inválido)" --> X1["Bloqueio imediato com mensagem clara"]
    B -- "Sim" --> C{"Nível do Preset?"}
    C -- "Nível 0 (Passivo)" --> E["Executa ação isolada por tabId"]
    C -- "Nível 1 ou Nível 2" --> D{"Consentimento válido para tabId + origin + nível?"}
    D -- "Sim (dentro do TTL)" --> F{"Nível 2 (Ponte Local)?"}
    F -- "Não" --> E
    F -- "Sim" --> G["Exibe prévia do preset + alvo + timeout e exige confirmação 1-clique"]
    G -- "Confirmado" --> H["Dispara para 127.0.0.1 com token e presetId"]
    G -- "Cancelado" --> X2["Aborta sem executar"]
    D -- "Não" --> M["Abre Painel de Confirmação de Escopo"]
    M --> N["Mostra Alvo (Origin/Host/IP), Nível e Aviso Legal"]
    N --> O["Usuário marca checkbox obrigatório de autorização formal"]
    O -- "Autorizar por 30 min" --> P["Grava ScopeConsent (UUID + tabId + origin + expiresAt) e Audit Log"]
    P --> F
    O -- "Cancelar" --> X2
```

#### Requisitos Obrigatórios do Painel de Escopo
1. **Exibição inequívoca do alvo:** Mostrar `Origin` (ex.: `https://app.exemplo.com`), `Hostname`, `IP de borda` (se conhecido) e `tabId` atual.
2. **Checkbox de responsabilidade (desmarcado por padrão):**
   > *"Confirmo que sou proprietário ou possuo autorização formal e documentada para executar verificações defensivas neste alvo (`<hostname>`)."*
3. **Justificativa / Ticket opcional:** Campo curto opcional (ex.: `Chamado #142` ou `Auditoria Interna Q1`) salvo no histórico local (Dexie) para rastreabilidade corporativa.
4. **Expiração e revogação automática:**
   - TTL padrão de **30 minutos** por par `(tabId, origin)`;
   - **Auto-revogação imediata** se a aba navegar para outro `origin`, for fechada (`chrome.tabs.onRemoved`) ou se o usuário clicar em `Revogar Escopo` no topo da aba `RECON`;
   - Nunca oferecer opção "Autorizar todos os sites (`*`)" — o consentimento é sempre granular por `origin`.
5. **Trilha de Auditoria Local (Dexie / IndexedDB):**
   - Tabela `recon_audit_log`: registra `{ id, timestamp, tabId, origin, presetId, mode: 'native' | 'local-bridge', scopeConfirmationId, ticketRef?, status, durationMs }`.
   - Permite exportar evidência local em JSON/Markdown para relatórios defensivos, sem enviar telemetria externa.

---

## 3. Parte II — Presets Futuros via Ponte Local Opcional (`127.0.0.1`)

> **Estado padrão:** **DESLIGADA**. O usuário precisa habilitar manualmente em Configurações (`ConfigManager`), iniciar o binário/serviço da ponte na própria máquina e parear o token local. A extensão continua 100% funcional sem ela.

### 3.1 Contrato de Segurança da Ponte Local

Para eliminar qualquer risco de *Command Injection* ou abuso remoto de uma porta local:

1. **Bind exclusivo em loopback:** O serviço escuta somente em `127.0.0.1:<porta>` (padrão sugerido `127.0.0.1:47821`), jamais em `0.0.0.0`.
2. **Autenticação e controle de origem:**
   - Rejeitar qualquer requisição cujo header `Origin` não corresponda exatamente a `chrome-extension://<PANOPTES_EXTENSION_ID>` (bloqueia CSRF/DNS rebinding de sites maliciosos).
   - Exigir header `X-Panoptes-Bridge-Token` (segredo aleatório de 256 bits gerado localmente na máquina do usuário e salvo apenas em `chrome.storage.local`).
3. **Catálogo fechado (`presetId`) — Proibido enviar comandos prontos:**
   - A extensão **nunca** envia strings de comando nem arrays arbitrários para a ponte.
   - A extensão envia apenas:
     ```json
     {
       "presetId": "BRG-01",
       "target": "exemplo.com",
       "tabId": 42,
       "scopeConfirmationId": "uuid-v4"
     }
     ```
   - A ponte valida `presetId` contra a whitelist fixa, revalida `target` do lado do servidor e executa o processo com **`spawn(binary, argsArray, { shell: false })`** (Node) ou `execFile` / `subprocess.run(args, shell=False)`.
4. **Sem privilégios elevados e concorrência controlada:**
   - Rodar sempre como usuário comum (nunca `sudo`/root);
   - Fila com no máximo `2` execuções simultâneas na ponte e suporte a cancelamento (`POST /v1/jobs/:id/cancel` → `SIGTERM`, seguido de `SIGKILL` após 2s).
5. **Restrição de saída e memória:**
   - `stdout` e `stderr` lidos em stream com corte rígido no limite de bytes do preset (matando o processo se ultrapassar), prevenindo DoS local na extensão.

---

### 3.2 Especificação dos 5 Presets Oficiais da Ponte Local

| ID | Ferramenta | Nome do Botão | Timeout | Limite de Saída | Escopo | Modo de Execução |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BRG-01` | `nmap` | **Portas Top 100 + Versões** | `60s` (`--host-timeout 45s`) | `512 KB` / máx. 100 portas | Nível 2 | `spawn("nmap", args, { shell: false })` |
| `BRG-02` | `whatweb` | **Fingerprint HTTP Leve (`-a 1`)** | `20s` | `128 KB` | Nível 2 | `spawn("whatweb", args, { shell: false })` |
| `BRG-03` | `whois` | **Consulta WHOIS (Domínio/IP)** | `15s` | `64 KB` / 400 linhas | Nível 2 | `spawn("whois", args, { shell: false })` |
| `BRG-04` | `dig` | **Auditoria DNS + SPF/DMARC** | `15s` total (`4s`/consulta) | `64 KB` / 200 registros | Nível 2 | `spawn("dig", args, { shell: false })` |
| `BRG-05` | `curl` | **Inspeção de Headers e Redirects** | `15s` (`--connect-timeout 8`) | `64 KB` / máx. 5 redirects | Nível 2 | `spawn("curl", args, { shell: false })` |

---

#### Preset `BRG-01` — `nmap` (Top 100 Portas TCP + Detecção de Serviços `-sV`)
- **Ferramenta:** `nmap`
- **Nome do Botão:** `Portas Top 100 + Versões`
- **Objetivo simples:** Mapeia rapidamente as 100 portas TCP mais comuns do alvo e identifica o banner/versão básica dos serviços expostos, sem scripts intrusivos nem necessidade de privilégio de administrador.
- **Tipo de Alvo Aceito:** `hostname` (FQDN válido) ou `IPv4`/`IPv6` público (sem CIDR, sem ranges `-`, sem vírgulas).
- **Comando (Array de Argumentos — `shell: false`):**
  ```json
  [
    "-sT",
    "-Pn",
    "--top-ports", "100",
    "-sV",
    "--version-light",
    "-T3",
    "--max-retries", "2",
    "--host-timeout", "45s",
    "-oX", "-",
    "--",
    "<VALIDATED_HOST_OR_IP>"
  ]
  ```
  - *Nota técnica:* `-sT` (TCP Connect) funciona sem `root` em Linux/macOS/Windows; `--version-light` (intensidade 2) reduz ruído e tempo mantendo `-sV`; `-T3` evita varredura agressiva (`-T4`/`-T5` proibidos); `-oX -` gera XML estruturado em stdout para parsing seguro; `--` impede *option injection*.
- **Flags Expressamente Bloqueadas:** `--script`, `-A`, `-O`, `-sU` massivo, `-p-`, `-T4`, `-T5`, `-iL`, `-oN`/`-oG`/`-oA` em disco arbitrário.
- **Timeout:** `60.000 ms` no controlador da ponte (com `--host-timeout 45s` no próprio Nmap).
- **Limite de Saída:** `512 KB` em stdout; máximo `100` portas retornadas.
- **Confirmação de Escopo:** **Nível 2 (Obrigatória + prévia de args + alvo exato)**.
- **Parser para UI:**
  - Parseia o XML do Nmap (`<host>`, `<address>`, `<ports><port>`) sem avaliar entidades externas XML (XXE desabilitado).
  - Contrato de saída:
    ```ts
    interface NmapPortItem {
      port: number;
      protocol: 'tcp';
      state: 'open' | 'closed' | 'filtered';
      service: string;
      product?: string;
      version?: string;
    }
    interface NmapUiResult {
      target: string;
      resolvedIp?: string;
      openPorts: NmapPortItem[];
      filteredCount: number;
      closedCount: number;
      durationMs: number;
    }
    ```
  - **UI:** Tabela limpa com Porta, Estado (badge verde/âmbar), Serviço e Produto/Versão, com opção de cruzar versões encontradas com o `cve-scanner.ts` local já existente no Panoptes.

---

#### Preset `BRG-02` — `whatweb` (Identificação Passiva/Leve `-a 1`)
- **Ferramenta:** `whatweb`
- **Nome do Botão:** `Fingerprint HTTP Leve (-a 1)`
- **Objetivo simples:** Identifica servidor web, frameworks, WAF, CMS e bibliotecas do alvo usando apenas o nível mínimo de agressividade (`-a 1`, stealthy — exatamente 1 requisição HTTP por alvo).
- **Tipo de Alvo Aceito:** URL `http://` ou `https://` validada (origem normalizada da aba ativa).
- **Comando (Array de Argumentos — `shell: false`):**
  ```json
  [
    "-a", "1",
    "--no-errors",
    "--open-timeout", "10",
    "--read-timeout", "10",
    "--max-redirects", "3",
    "--log-json=-",
    "--",
    "<VALIDATED_ORIGIN_URL>"
  ]
  ```
- **Flags Expressamente Bloqueadas:** `-a 3`, `-a 4` (modos agressivos/heavy), `--input-file`, `--custom-plugin`, execução de código externo.
- **Timeout:** `20.000 ms`.
- **Limite de Saída:** `128 KB` em stdout; máximo `100` plugins/tecnologias exibidos.
- **Confirmação de Escopo:** **Nível 2 (Obrigatória)**.
- **Parser para UI:**
  - Parseia linhas JSON de `--log-json=-`, normalizando `{ target, httpStatus, plugins: Array<{ name: string; versions: string[]; details: string[] }> }`.
  - **UI:** Chips de tecnologias categorizadas com indicador de diferença frente à detecção nativa (`tech-fingerprint.ts`) para enriquecer a auditoria sem sobrescrever o cache nativo.

---

#### Preset `BRG-03` — `whois` (Registro de Domínio / Bloco IP)
- **Ferramenta:** `whois`
- **Nome do Botão:** `Consulta WHOIS`
- **Objetivo simples:** Consulta dados públicos de registro do domínio raiz ou bloco IP (registrador, datas de criação/expiração, nameservers e organização/ASN) para validar propriedade e escopo.
- **Tipo de Alvo Aceito:** `rootDomain` (ex.: `exemplo.com.br`) ou `IPv4`/`IPv6` público.
- **Comando (Array de Argumentos — `shell: false`):**
  ```json
  [
    "--",
    "<VALIDATED_ROOT_DOMAIN_OR_IP>"
  ]
  ```
- **Flags Expressamente Bloqueadas:** `-h` arbitrário para hosts internos/privados (SSRF via porta 43).
- **Timeout:** `15.000 ms`.
- **Limite de Saída:** `64 KB` ou `400` linhas (truncando avisos legais repetitivos de registradores).
- **Confirmação de Escopo:** **Nível 2 (Obrigatória por acionar a Ponte Local)** — observando que WHOIS consulta servidores de registro públicos, não o servidor da aplicação.
- **Parser para UI:**
  - Extrai pares chave-valor normalizados entre formatos internacionais e Registro.br (`Registrar`, `Creation Date`/`created`, `Registry Expiry Date`/`expires`, `Domain Status`/`status`, `Name Server`/`nserver`, `OrgName`/`owner`, `ASN`).
  - **UI:** Card estruturado de "Identidade e Propriedade" + acordeão com saída bruta sanitizada.

---

#### Preset `BRG-04` — `dig` (DNS Completo: A, AAAA, MX, NS, TXT + SPF/DMARC)
- **Ferramenta:** `dig`
- **Nome do Botão:** `Auditoria DNS + SPF/DMARC`
- **Objetivo simples:** Resolve os registros essenciais do domínio (`A`, `AAAA`, `MX`, `NS`, `TXT`) e verifica especificamente as políticas de segurança de e-mail **SPF** e **DMARC** contra falsificação (*spoofing*).
- **Tipo de Alvo Aceito:** `hostname` e `rootDomain` validados.
- **Comando (Sequência fixa de arrays — `shell: false`):**
  A ponte executa 6 consultas leves em paralelo controlado (`maxConcurrency: 3`):
  ```json
  [
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "<VALIDATED_DOMAIN>", "A"],
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "<VALIDATED_DOMAIN>", "AAAA"],
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "<VALIDATED_ROOT_DOMAIN>", "MX"],
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "<VALIDATED_ROOT_DOMAIN>", "NS"],
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "<VALIDATED_ROOT_DOMAIN>", "TXT"],
    ["+noall", "+answer", "+tries=2", "+time=4", "--", "_dmarc.<VALIDATED_ROOT_DOMAIN>", "TXT"]
  ]
  ```
- **Flags Expressamente Bloqueadas:** `AXFR`, `IXFR` (transferência de zona não autorizada), `ANY` amplificador, `-f` (leitura de arquivo), `@<servidor_arbitrário>` sem allowlist.
- **Timeout:** `4.000 ms` por consulta (`+time=4`), `15.000 ms` global.
- **Limite de Saída:** `64 KB` agregados / até `200` registros DNS.
- **Confirmação de Escopo:** **Nível 2 (Obrigatória)**.
- **Parser para UI:**
  - Estrutura cada linha da seção `ANSWER` em `{ name, ttl, type, value }`.
  - **Avaliador defensivo SPF/DMARC:**
    - **SPF:** Busca registro `TXT` começando com `v=spf1`; classifica política final (`-all` rigoroso, `~all` softfail, `?all`/`+all` fraco ou `ausente`).
    - **DMARC:** Busca registro `TXT` em `_dmarc.<rootDomain>` começando com `v=DMARC1`; extrai `p=` (`reject`, `quarantine`, `none`), `sp=`, `pct=` e `rua=`.
  - **UI:** Painel de saúde de e-mail (badges verdes/âmbar/vermelho para SPF e DMARC) seguido de abas compactas `A/AAAA`, `MX`, `NS` e `TXT`.

---

#### Preset `BRG-05` — `curl` (Cabeçalhos HTTP e Cadeia de Redirects `-sIL`)
- **Ferramenta:** `curl`
- **Nome do Botão:** `Inspecionar Headers e Redirects`
- **Objetivo simples:** Segue apenas cabeçalhos HTTP (`HEAD`) e redirecionamentos do alvo (`-sIL` com proteções extras) para auditar cadeia HTTP→HTTPS, HSTS, cookies, servidor de borda e destino final sem baixar corpo pesado.
- **Tipo de Alvo Aceito:** URL `http://` ou `https://` validada.
- **Comando (Array de Argumentos — `shell: false`):**
  ```json
  [
    "-s", "-S",
    "-I",
    "-L",
    "--max-redirs", "5",
    "--connect-timeout", "8",
    "--max-time", "15",
    "--proto", "=http,https",
    "--proto-redir", "=http,https",
    "--",
    "<VALIDATED_URL>"
  ]
  ```
  - *Nota técnica:* Equivalente endurecido de `curl -sIL`: adiciona `-S` (reporta erro legível em falha), `--max-redirs 5` (evita loop infinito), `--proto =http,https` e `--proto-redir =http,https` (bloqueia `file://`, `gopher://`, `dict://`, `ftp://` mesmo via redirect 302 malicioso).
- **Flags Expressamente Bloqueadas:** `-K`/`--config`, `-o`/`-O` (escrita em disco), `-d`/`--data`/`-F` (envio de payloads/arquivos locais com `@/etc/passwd`), `-k`/`--insecure` (exceto se opt-in futuro explícito), `--next`.
- **Timeout:** `15.000 ms` (`--max-time 15`).
- **Limite de Saída:** `64 KB` em stdout; máximo `6` saltos (requisição inicial + 5 redirecionamentos).
- **Confirmação de Escopo:** **Nível 2 (Obrigatória)**.
- **Parser para UI:**
  - Divide o output por blocos `HTTP/...` formando a trilha de saltos:
    ```ts
    interface CurlHop {
      hopIndex: number;
      httpVersion: string;
      statusCode: number;
      statusText: string;
      location?: string;
      headers: Record<string, string>;
    }
    interface CurlUiResult {
      initialUrl: string;
      finalUrl?: string;
      hops: CurlHop[];
      enforcesHttps: boolean;
      hasHstsOnFinal: boolean;
      durationMs: number;
    }
    ```
  - **UI:** Linha do tempo vertical dos saltos (`301 → 302 → 200`), destaque para upgrade HTTP→HTTPS e integração visual com a nota de cabeçalhos de segurança (`headers-analyzer.ts`).

---

### 3.3 Roadmap Futuro Condicional (Fora do Escopo da Fase V)

Caso a Ponte Local seja adotada em fases futuras (Fase VI+), ferramentas estritamente defensivas como **`sslscan`** (auditoria de cifras TLS/certificados), **`wafw00f`** (detecção de WAF) e **`nuclei` restrito a templates `info`/`ssl`/`dns`/`http-exposures` passivos** poderão seguir exatamente este mesmo contrato de whitelist em array de argumentos, mediante nova aprovação de escopo.

---

## 4. Travas de Segurança, Validação de Alvo e Proibições Expressas

### 4.1 Proibição Expressa (Denylist Permanente)

As categorias e ferramentas abaixo são **estritamente proibidas** no Panoptes (tanto na extensão quanto na Ponte Local):

| Categoria Proibida | Exemplos Bloqueados | Motivo |
| :--- | :--- | :--- |
| Exploração ativa / Injeção | `sqlmap`, `metasploit`, `commix`, `xsstrike`, exploits NSE | Alto risco de dano, alteração de dados e violação legal |
| Scanners ativos invasivos | `wapiti`, `zaproxy` (active scan), `w3af`, `arachni`, `nikto` agressivo | Disparam payloads destrutivos, criam registros/erros em produção |
| Força bruta / Fuzzing agressivo | `hydra`, `medusa`, `ffuf`, `gobuster`, `dirb`, `wfuzz`, `masscan` | Bloqueio de contas, saturação de WAF/servidor e comportamento de DoS |
| Negação de Serviço (DoS) | `hping3`, `slowloris`, flood HTTP/TCP, concorrência irrestrita | Indisponibilidade de serviço |
| Execução arbitrária de shell | `bash -c`, `sh -c`, `cmd /c`, `powershell -Command`, eval remoto | Risco crítico de RCE / Command Injection |

### 4.2 Validação Estrita de Alvo (Aplicada na Extensão E Revalidada na Ponte)

Antes de qualquer requisição ativa (Nível 1) ou chamada à Ponte Local (Nível 2), o alvo deve passar por um validador determinístico:

1. **Bloqueio de metacaracteres e controle:** Rejeitar imediatamente se o alvo contiver qualquer caractere fora do alfabeto permitido, incluindo `;`, `|`, `&`, `$`, `` ` ``, `(`, `)`, `{`, `}`, `[`, `]`, `<`, `>`, `\`, `'`, `"`, espaço, `\t`, `\r`, `\n`, `\0` ou caracteres não-ASCII sem conversão Punycode validada.
2. **Bloqueio de *Option Injection*:** Rejeitar qualquer hostname/IP que comece com `-` e exigir `--` antes do argumento posicional de alvo em todos os presets da Ponte.
3. **Regex de Hostname (FQDN):**
   - Comprimento total entre `1` e `253` caracteres;
   - Cada rótulo entre `1` e `63` caracteres: `^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$` (case-insensitive, normalizado para minúsculas).
4. **Validação de IP:** Apenas IPv4 (`0-255` por octeto, sem notação octal/hexadecimal/inteiro) ou IPv6 canônico validado por parser estrito.
5. **Validação de URL (`NAT-*`, `BRG-02`, `BRG-05`):**
   - Apenas `protocol === 'http:' || protocol === 'https:'`;
   - Rejeitar credenciais embutidas na URL (`user:pass@host`);
   - Rejeitar caminhos com traversal (`..`) ou fragmentos malformados.
6. **Proteção SSRF / Redes Privadas e Link-Local:**
   - Bloquear por padrão destinos que sejam ou resolvam para: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (cloud metadata), `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10` e `localhost` / `*.local` / `*.internal`.
   - Caso um auditor precise testar explicitamente um ambiente homologado em rede privada, isso exigirá uma flag separada de configuração ("Permitir alvos em rede privada/laboratório", desligada por padrão) + confirmação adicional no modal de escopo.

### 4.3 Proteções Operacionais e de Repositório
- Nunca varrer ou ler `.git/`, `node_modules/`, `target/`, `dist/`, `.venv/` ou arquivos `.env`.
- Todas as requisições da extensão devem respeitar timeout via `AbortController` e limites de bytes via leitura incremental.

---

## 5. Critérios de Aceite (Validação para Onda 2, `@QA-Testes` e `@AppSec-Compliance`)

### Módulos Nativos (100% Extensão)
- [ ] **Zero dependência externa:** Todos os presets `NAT-01` a `NAT-09` funcionam em Chrome/Brave/Edge (Windows, Linux e macOS) sem instalar nada além da extensão.
- [ ] **Isolamento por `tabId`:** Ao iniciar `NAT-02` ou `NAT-06` na Aba A e trocar imediatamente para a Aba B (ou navegar a Aba A para outro domínio), o resultado da Aba A nunca sobrescreve nem aparece na Aba B.
- [ ] **Proteção contra páginas internas:** Em `chrome://extensions`, `about:blank` ou `file://`, todos os botões de recon ficam desabilitados com explicação clara.
- [ ] **Extrator de Superfície (`NAT-01` / `NAT-02`):** Deduplica links/e-mails/endpoints, descarta falsos positivos de imagem (`@2x.png`), respeita limite de 15 scripts / 512 KB por script e nunca executa JS baixado.
- [ ] **Arquivos Públicos (`NAT-03..06`):** Detecta `soft404` (HTML retornado com status 200), faz fallback de `/.well-known/security.txt` para `/security.txt` e sinaliza `Expires` vencido.
- [ ] **Dorks (`NAT-07..09`):** Abrem exatamente 1 aba por clique com query URL-encoded e domínio validado, sem requests automáticos em background para Google/Shodan/Censys.

### Painel de Confirmação de Escopo
- [ ] **Bloqueio antes de ação ativa:** Nenhum preset Nível 1 (`NAT-02..06`) dispara requisições antes de o usuário marcar o checkbox de autorização para o `origin` atual.
- [ ] **Granularidade e revogação:** O consentimento vale somente para `(tabId, origin)` com TTL de 30 min e é revogado ao trocar de domínio ou clicar em `Revogar Escopo`.
- [ ] **Audit Log local:** Cada execução gera registro em armazenamento local sem enviar telemetria externa.

### Ponte Local Opcional (`127.0.0.1`)
- [ ] **Desligada por padrão:** Extensão não tenta conectar em `127.0.0.1` enquanto o usuário não ativar a opção explicitamente.
- [ ] **Zero shell injection:** Todos os presets `BRG-01..05` usam catálogo fechado por `presetId`, array de argumentos com `shell: false`, separador `--` e validação estrita de alvo em ambas as pontas.
- [ ] **Denylist garantida:** Nenhuma menção ou rota executável para `sqlmap`, `wapiti`, `zaproxy`, exploits, força bruta agressiva ou DoS.
- [ ] **Segurança de rede local:** Ponte aceita apenas `127.0.0.1`, valida `Origin` da extensão e exige token local.

### Build e Integridade
- [ ] Após a implementação na Onda 2, `npm run build` conclui com **0 erros** de TypeScript e Vite.
