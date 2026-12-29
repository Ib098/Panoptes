# Panoptes

> Extensão de navegador (**Manifest V3**) para o painel lateral (*Side Panel*) do Chrome, Brave e Edge que reúne inspeção de stack, cabeçalhos HTTP, flags de cookies, OSINT, reconhecimento de superfície e **ponte local opcional** em 1 clique.

O Panoptes funciona de forma **100% independente no navegador** (Windows, Linux e macOS, sem Docker ou servidores). Para quem quiser ir além, inclui uma **Ponte Local Opcional (`127.0.0.1`)** em Python stdlib puro, **desligada por padrão**, que permite acionar ferramentas de linha de comando (`nmap`, `whatweb`, `whois`, `dig` e `curl`) direto da aba `RECON`.

---

## Principais Recursos

| Módulo | O que faz |
| :--- | :--- |
| **TECHS** | Identifica frameworks (React, Vue, Next.js, etc.), CMS, bibliotecas, CDNs, analytics e pistas de backend (`PHP`, `ASP.NET`, `Python/Django`) com leitura de versões quando disponíveis. |
| **CVEs (Local)** | Cruza offline as versões detectadas com uma base local de vulnerabilidades conhecidas. |
| **HDRS & Cookies** | Avalia cabeçalhos HTTP (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy e Permissions-Policy) com nota de **A+** a **F** e audita flags de `Set-Cookie` (`HttpOnly`, `Secure`, `SameSite`) sem armazenar valores. |
| **OSINT** | Consulta informações públicas do IP de borda (ASN, organização, ISP, portas e hostnames) via Shodan InternetDB e `ipwho.is`, com suporte opcional a chave BYOK. |
| **SUBS** | Busca subdomínios passivamente via `crt.sh` (*Certificate Transparency Logs*). |
| **Exportação 1-Clique** | Gera e baixa localmente o relatório consolidado da aba em **JSON** (`schemaVersion: "1.0.0"`) ou **Markdown**, sem cabeçalhos brutos, valores de cookies ou chaves/tokens. |
| **Audit Log Local** | Registra em IndexedDB (**Dexie**) confirmações, revogações e expirações de escopo, além de execuções da ponte (`BRIDGE_RUN`), com suporte a `ticketRef` opcional. |

### Aba `RECON` (1-Clique)
- **Superfície (`NAT-01`):** extrai links internos, de subdomínio e externos, e-mails e rotas em scripts inline da página aberta.
- **Endpoints JS (`NAT-02`):** analisa scripts da mesma origem em busca de rotas de API, GraphQL, Auth e WebSocket.
- **Arquivos Públicos (`NAT-03` a `NAT-06`):** verifica `/robots.txt`, `/sitemap.xml` e `/.well-known/security.txt` (com fallback para `/security.txt` e detecção de 404 falsos).
- **Dorks (`NAT-07` a `NAT-09`):** gera atalhos de busca prontos para **Google**, **Shodan** e **Censys** (1 aba por clique).
- **Ponte Local (`BRG-01` a `BRG-05`, opcional):** executa presets com `allowlist` fechada quando o servidor local está ativo e autorizado.

---

## Como Instalar a Extensão

### Pré-requisitos
- **Node.js** v18+
- Navegador baseado em Chromium (**Chrome**, **Brave** ou **Edge**)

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
3. Abra `chrome://extensions/` (ou `brave://extensions/` / `edge://extensions/`).
4. Ative o **Modo do desenvolvedor** (canto superior direito).
5. Clique em **Carregar sem compactação** (*Load unpacked*) e selecione a pasta `dist/`.
6. Abra qualquer site público, recarregue a página (**F5**) e clique no ícone do **Panoptes**.

---

## Como Usar a Aba `RECON`

1. **Ações passivas (rodam direto):**
   - **Superfície (`NAT-01`):** clique em **Extrair Links e E-mails**.
   - **Dorks (`NAT-07` a `NAT-09`):** clique em qualquer atalho para abrir uma busca externa em nova aba.
2. **Ações ativas-leves e Ponte Local (pedem confirmação):**
   - Para rodar **Endpoints JS (`NAT-02`)**, **Arquivos Públicos (`NAT-06`)** ou presets **`BRG-*`**, marque a caixa de escopo autorizado no topo da aba (opcionalmente informando um `ticketRef`) e clique em **Autorizar por 30 min**.
   - A autorização é isolada por aba (`tabId`) e domínio, sendo revogada automaticamente ao trocar de origem, fechar a aba ou após 30 minutos.

---

## Ponte Local Opcional (`127.0.0.1`)

A ponte é **desligada por padrão (`enabled: false`)** e não adiciona permissões ao `manifest.json` nem dependências npm. O servidor em `bridge/` usa apenas **Python 3.11+ stdlib** (sem `pip install` obrigatório) e funciona em Windows e Linux.

### 1. Iniciar o servidor local
```bash
python3 bridge/server.py
```
Ao iniciar, o terminal exibe a **porta** (padrão `8765`) e um **token efêmero** único para aquela execução.

### 2. Conectar na extensão
1. No painel do Panoptes, clique na **engrenagem** (Configurações).
2. Ative a **Ponte Local (127.0.0.1)**.
3. Informe a **porta** e cole o **token** exibido no terminal.
4. Na aba **`RECON` → `Ponte`**, confira o status **ONLINE** e as ferramentas detectadas no seu `PATH`.

### Presets disponíveis (`allowlist` fechada)

| Preset | Ferramenta | Função |
| :--- | :--- | :--- |
| `BRG-01` | `nmap` | Varredura rápida das top 100 portas TCP (`-sT -Pn -sV --version-light`) |
| `BRG-02` | `whatweb` | Fingerprint HTTP de baixa agressividade (`-a 1`, sem seguir redirects) |
| `BRG-03` | `whois` | Consulta WHOIS do domínio alvo |
| `BRG-04` | `dig` | 6 consultas DNS (`A`, `AAAA`, `MX`, `NS`, `TXT` e `_dmarc`) |
| `BRG-05` | `curl` | Inspeção de cabeçalhos HTTP (máx. 5 saltos com anti-SSRF e `Set-Cookie` redigido) |

> **Nota (Linux/Ubuntu):** em algumas versões empacotadas do `whatweb`, pode ocorrer `LoadError` ao buscar `/usr/bin/lib/messages`. Consulte `bridge/README.md` para detalhes de compatibilidade entre Windows e Linux.

---

## Segurança e Uso Responsável

> **Aviso de uso autorizado:** esta ferramenta é destinada exclusivamente a fins educacionais, análise defensiva e testes de segurança em ativos próprios ou com autorização prévia por escrito.

- **Sem ferramentas invasivas:** o Panoptes não inclui exploits, força bruta ou scanners agressivos (`sqlmap`, `wapiti`, `zaproxy`, `hydra`, `ffuf`).
- **Isolamento por aba:** todos os dados de auditoria e escopo são separados por `tabId` e resetados ao mudar de origem.
- **Proteções na extensão:** bloqueio de alvos privados/locais (`localhost`, IPs internos, `chrome://`, etc.) nas ações ativas e OSINT, sem `dangerouslySetInnerHTML`, `innerHTML` ou `eval`.
- **Privacidade de cookies e tokens:** cookies têm apenas nomes e flags de segurança analisados; valores sensíveis, `rawHeaders` e o token da ponte não entram no `Audit Log` nem nos relatórios exportados.
- **Hardening da Ponte Local:**
  - Bind fixo em `127.0.0.1` e validação estrita de `Host` (anti-DNS-rebinding) e `Origin` (bloqueia origens web com `403`).
  - Token efêmero (`X-Panoptes-Token`) comparado em tempo constante (`hmac.compare_digest`).
  - Execução via `subprocess.run(..., shell=False)` com `allowlist` fixa, validação de alvo e resolução DNS anti-SSRF (inclusive fixando IP com `--resolve` no `curl` e bloqueando redirects no `whatweb`).
  - Limite de payload (`4096` bytes), concorrência controlada (`2` jobs simultâneos), timeout por preset e truncamento seguro de saída com remoção de códigos ANSI.

---

## Stack

- **Extensão:** TypeScript · React 18 · Vite 5 · `@crxjs/vite-plugin` · Zustand · Dexie · Lucide React · Chrome Extensions Manifest V3
- **Ponte Local (opcional):** Python 3.11+ (stdlib: `http.server`, `subprocess`, `ipaddress`, `hmac`, `secrets`, `unittest`)
```
