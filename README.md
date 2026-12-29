# Panoptes

Extensão de navegador (**Manifest V3**) que roda no painel lateral (Side Panel) do Chrome, Brave e Edge para inspecionar sites com **1 clique**: tecnologias usadas, cabeçalhos de segurança HTTP, subdomínios, informações públicas do servidor e superfície da página.

> **100% extensão:** funciona no Windows, Linux e macOS sem precisar instalar Docker, Python ou servidores externos.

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
