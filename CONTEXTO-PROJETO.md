# CONTEXTO DO PROJETO — PANOPTES

- **Diretório exclusivo:** `/workspace/panoptes` *(no host Linux: `/home/bruno/OpenBotDocker/panoptes`)*
- **Tipo:** Extensão de navegador **Manifest V3** (Chrome, Brave, Edge) com Side Panel.
- **Stack travada:** TypeScript estrito, React 18, Vite 5, `@crxjs/vite-plugin`, `lucide-react`, `zustand`, `dexie`, Chrome APIs (`activeTab`, `scripting`, `storage`, `webRequest`, `sidePanel`).
- **Proibições:** Não exigir Docker, Linux ou servidor externo para o funcionamento padrão da extensão. Não usar `sqlmap`, exploits, força bruta agressiva ou DoS.

## O que já existe (Modo Brownfield)
- `src/background/service-worker.ts`: interceptação passiva de headers (`onHeadersReceived`), IP de borda (`onResponseStarted`), sonda `MAIN` world, cache isolado por `tabId` e ponte OSINT.
- `src/core/engines/headers-analyzer.ts`: nota determinística OWASP (A+ a F).
- `src/core/engines/tech-fingerprint.ts`: detecção de frontend, CMS, analytics e backend (URL/headers/cookies).
- `src/core/engines/cve-scanner.ts`: cruzamento local/offline de versões com CVEs conhecidas.
- `src/core/services/config-manager.ts` e `shodan-client.ts`: modelo BYOK com fallback automático para Shodan InternetDB.
- `src/core/services/subdomain-scanner.ts`: subdomínios passivos via `crt.sh` (CT Logs).
- `src/ui/sidepanel/sidepanel.tsx`: interface lateral com abas de auditoria.

## Diretriz de Produto
- **100% extensão primeiro:** todo recurso novo deve rodar nativamente no navegador (Windows, Linux e macOS) sem instalar nada fora.
- **Ponte Local (futura/opcional):** ficará desligada por padrão e só servirá para quem quiser acionar ferramentas locais (`nmap`, `whatweb`, `whois`, `dig`, `curl`) via `127.0.0.1` com confirmação explícita de escopo.

## Regras de Segurança e Validação
- Manter estado/cache estritamente isolado por `tabId` (evitar *stale state* entre abas).
- Nunca varrer `node_modules/`, `dist/` ou `.git/`.
- Comando obrigatório de validação após qualquer alteração de código: `npm run build` (0 erros TypeScript/Vite).