# Panoptes

Extensão de navegador (**Manifest V3**) que roda no painel lateral (Side Panel) do Chrome, Brave e Edge para inspecionar sites com **1 clique**: tecnologias usadas, cabeçalhos de segurança HTTP, subdomínios, informações públicas do servidor e superfície da página.

> **Extensão pura:** funciona no Windows, Linux e macOS sem precisar instalar Docker, Python ou servidores externos.

---

## O que o Panoptes faz hoje

- **Tecnologias & Stack:** identifica frameworks (React, Vue, Next.js, etc.), CMS, bibliotecas, CDN, analytics e pistas de backend (ex.: PHP, ASP.NET, Python/Django) com leitura de versões quando disponíveis.
- **Vulnerabilidades Conhecidas (CVEs):** cruza localmente/offline as versões detectadas com uma base de CVEs conhecidas.
- **Headers de Segurança (OWASP):** analisa os cabeçalhos HTTP da página (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy e Permissions-Policy) e dá uma nota de **A+** a **F**.
- **OSINT & IP de Borda:** consulta informações públicas do IP remoto (com fallback automático para Shodan InternetDB e ipwho.is).
- **Subdomínios Passivos:** busca subdomínios registrados publicamente via `crt.sh` (Certificate Transparency Logs).
- **Nova aba `RECON` (1-Clique):**
  - **Superfície (`NAT-01`):** extrai links (internos, subdomínios, externos), e-mails e rotas em scripts inline direto da página aberta.
  - **Endpoints JS (`NAT-02`):** analisa scripts da mesma origem em busca de rotas de API, GraphQL, Auth e WebSocket.
  - **Arquivos Públicos (`NAT-03` a `NAT-06`):** verifica `/robots.txt`, `/sitemap.xml` e `/.well-known/security.txt` (com fallback para `/security.txt` e detecção de páginas 404 falsas).
  - **Dorks (`NAT-07` a `NAT-09`):** gera buscas prontas para **Google**, **Shodan** e **Censys** — cada clique abre apenas 1 aba nova.

---

## Como instalar e testar

### Pré-requisitos
- [Node.js](https://nodejs.org/) (v18+ recomendado)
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
5. Clique em **Carregar sem compactação** (*Load unpacked*) e selecione a pasta **`dist/`**.
6. Abra qualquer site público, recarregue a página (**F5**) e clique no ícone do **Panoptes** para abrir o painel lateral.

---

## Como usar a aba `RECON`

1. **Ações passivas (rodam direto):**
   - Em **Superfície**, clique em **Extrair Links e E-mails (`NAT-01`)**.
   - Em **Dorks**, clique em qualquer atalho para abrir uma busca pronta no Google, Shodan ou Censys.
2. **Ações ativas-leves (pedem confirmação):**
   - Para usar **Mapear Endpoints JS (`NAT-02`)** ou **Auditar Arquivos Públicos (`NAT-06`)**, marque a caixa de confirmação de escopo autorizado no topo da aba e clique em **Autorizar por 30 min**.
   - A autorização vale apenas para aquela aba e domínio, e é revogada automaticamente ao trocar de site, fechar a aba ou após 30 minutos.

---

## Segurança e Uso Responsável

- O Panoptes **não** inclui exploits, força bruta ou ferramentas invasivas (como `sqlmap`, `wapiti` ou `zaproxy`).
- As ações são isoladas por aba (`tabId`), evitando mistura de dados ao alternar entre sites.
- Redirecionamentos externos e alvos privados/locais (`localhost`, IPs internos, `chrome://`, etc.) são bloqueados nas ações ativas e nas consultas OSINT externas.
- Os cookies inspecionados para detecção de stack têm apenas seus **nomes** lidos — valores sensíveis não são armazenados.
- Relatórios técnicos e pareceres da última auditoria estão em [`docs/`](docs/):
  - `01-CATALOGO-PRESETS-RECON.md`
  - `02-ARQUITETURA-FASE5.md`
  - `03-QA-REPORT.md`
  - `04-SECURITY-AUDIT.md` (Veredito: **APROVADO**)

---

## O que ainda é plano futuro (Roadmap)

- **Audit Log local (Dexie):** persistir o campo opcional de ticket/referência e o histórico de autorizações de escopo no navegador.
- **Ponte Local opcional (`127.0.0.1`):** desligada por padrão (atualmente existe apenas o contrato em `config-manager.ts`), planejada para quem quiser integrar ferramentas instaladas na própria máquina (`nmap`, `whatweb`, `whois`, `dig`, `curl`).

---

## Stack

TypeScript · React 18 · Vite 5 · `@crxjs/vite-plugin` · Zustand · Dexie · Lucide React · Chrome Extensions Manifest V3
```
