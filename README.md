# Panoptes

Extensão de navegador (**Manifest V3**) que roda no painel lateral (Side Panel) do Chrome, Brave e Edge para inspecionar sites com **1 clique**: tecnologias usadas, cabeçalhos de segurança HTTP, flags de cookies, subdomínios, informações públicas do servidor e superfície da página.

> **Extensão pura:** funciona no Windows, Linux e macOS sem precisar instalar Docker, Python ou servidores externos.

---

## O que o Panoptes faz hoje

- **Tecnologias & Stack:** identifica frameworks (React, Vue, Next.js, etc.), CMS, bibliotecas, CDN, analytics e pistas de backend (ex.: PHP, ASP.NET, Python/Django) com leitura de versões quando disponíveis.
- **Vulnerabilidades Conhecidas (CVEs):** cruza localmente/offline as versões detectadas com uma base de CVEs conhecidas.
- **Headers de Segurança (OWASP):** analisa os cabeçalhos HTTP da página (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` e `Permissions-Policy`) e dá uma nota de **A+** a **F**.
- **Auditoria de Flags de Cookies (`Set-Cookie`):** avalia `HttpOnly`, `Secure`, `SameSite` e o nível de risco (`OK`, `BAIXA`, `MÉDIA`, `ALTA`) direto na aba `HDRS`, sem armazenar valores de cookies.
- **OSINT & IP de Borda:** consulta informações públicas do IP remoto (com fallback automático para Shodan InternetDB e ipwho.is).
- **Subdomínios Passivos:** busca subdomínios registrados publicamente via `crt.sh` (Certificate Transparency Logs).
- **Exportação 1-Clique (`JSON` e `MD`):** gera e baixa localmente o relatório completo da aba ativa (`schemaVersion: 1.0.0`), com escape seguro e sem incluir cabeçalhos brutos, valores de cookies ou chaves de API.
- **Audit Log Local (IndexedDB / Dexie):** mantém histórico local de autorizações, revogações e expirações de escopo com suporte a `ticketRef` opcional.
- **Aba `RECON` (1-Clique):**
  - **Superfície (`NAT-01`):** extrai links (internos, subdomínios, externos), e-mails e rotas em scripts inline direto da página aberta.
  - **Endpoints JS (`NAT-02`):** analisa scripts da mesma origem em busca de rotas de API, GraphQL, Auth e WebSocket.
  - **Arquivos Públicos (`NAT-03` a `NAT-06`):** verifica `/robots.txt`, `/sitemap.xml` e `/.well-known/security.txt` (com fallback para `/security.txt` e detecção de páginas 404 falsas).
  - **Dorks (`NAT-07` a `NAT-09`):** gera buscas prontas para **Google**, **Shodan** e **Censys** — cada clique abre apenas 1 aba nova.

---

## Como instalar e testar

### Pré-requisitos
- Node.js (v18+ recomendado)
- Navegador baseado em Chromium (Chrome, Brave ou Edge)

### Passo a passo
1. Clone o repositório e entre na pasta:
   ```bash
   git clone [https://github.com/Ib098/Panoptes.git](https://github.com/Ib098/Panoptes.git)
   cd Panoptes
   ```
2. Instale as dependências e gere o build:
   ```bash
   npm install
   npm run build
   ```
3. Abra o navegador em `chrome://extensions/` (ou `brave://extensions/` / `edge://extensions/`).
4. Ative o **Modo do desenvolvedor** (canto superior direito).
5. Clique em **Carregar sem compactação** (*Load unpacked*) e selecione a pasta `dist/`.
6. Abra qualquer site público, recarregue a página (**F5**) e clique no ícone do **Panoptes** para abrir o painel lateral.

---

## Como usar a aba `RECON`

1. **Ações passivas (rodam direto):**
   - Em **Superfície**, clique em **Extrair Links e E-mails (`NAT-01`)**.
   - Em **Dorks**, clique em qualquer atalho para abrir uma busca pronta no Google, Shodan ou Censys.
2. **Ações ativas-leves (pedem confirmação):**
   - Para usar **Mapear Endpoints JS (`NAT-02`)** ou **Auditar Arquivos Públicos (`NAT-06`)**, marque a caixa de confirmação de escopo autorizado no topo da aba (opcionalmente informando um `ticketRef`) e clique em **Autorizar por 30 min**.
   - A autorização vale apenas para aquela aba e domínio, e é revogada automaticamente ao trocar de site, fechar a aba ou após 30 minutos. Todas as confirmações e revogações ficam registradas no **Audit Log**.

---

## Segurança e Uso Responsável

> **Aviso de uso autorizado:** esta extensão é fornecida apenas para fins educacionais, análise defensiva e testes de segurança em ativos próprios ou com autorização prévia por escrito.

- O Panoptes **não** inclui exploits, força bruta ou ferramentas invasivas (como `sqlmap`, `wapiti` ou `zaproxy`).
- As ações são isoladas por aba (`tabId`), evitando mistura de dados ao alternar entre sites.
- Redirecionamentos externos e alvos privados/locais (`localhost`, IPs internos, `chrome://`, etc.) são bloqueados nas ações ativas e nas consultas OSINT externas.
- Os cookies inspecionados têm apenas seus **nomes e flags de segurança** (`HttpOnly`, `Secure`, `SameSite`) analisados — valores sensíveis nunca são armazenados ou exportados.

---

## Stack

TypeScript · React 18 · Vite 5 · `@crxjs/vite-plugin` · Zustand · Dexie · Lucide React · Chrome Extensions Manifest V3
```
