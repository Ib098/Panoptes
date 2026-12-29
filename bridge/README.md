# Panoptes Local Bridge (Opcional — `127.0.0.1`)

Servidor HTTP local **opcional** e **desligado por padrão** na extensão Panoptes.
Executa apenas um catálogo fechado de presets defensivos (`BRG-01` a `BRG-05`) em alvos públicos autorizados.

## Requisitos

- Python **3.11+** (usa apenas a biblioteca padrão; **não requer `pip install`**).
- Ferramentas opcionais no `PATH` (detectadas automaticamente em `/capabilities`):
  - `nmap` (`BRG-01`)
  - `whatweb` (`BRG-02`)
  - `whois` / `whois64` no Windows (`BRG-03`)
  - `dig` (`BRG-04`)
  - `curl` (`BRG-05`, nativo em Windows 10/11 e Linux)

## Como iniciar

### Linux / macOS
```bash
python3 bridge/server.py --port 8765
```

### Windows (PowerShell / CMD)
```powershell
python bridge/server.py --port 8765
```

O terminal exibirá um token efêmero (`secrets.token_urlsafe(32)`). Ative a Ponte Local no modal **Configurações** da extensão, informe a porta (`8765`) e cole o token.

## Segurança

- Bind estrito em `127.0.0.1` (sem exposição à rede local).
- Autenticação obrigatória via `X-Panoptes-Token` com comparação em tempo constante (`hmac.compare_digest`).
- Proteção contra DNS rebinding (`Host` deve ser exatamente `127.0.0.1:<port>`).
- Origens web (`http://`, `https://`, `null`) são bloqueadas com `403 Forbidden`.
- Validação de alvo + resolução DNS anti-SSRF (bloqueia loopback, RFC1918, link-local, CGNAT e IPv6 privado).
- Execução sem shell (`shell=False`), timeouts e truncamento de saída.
- `BRG-05` (`curl`) revalida DNS em cada redirecionamento e redige valores de `Set-Cookie`.

## Testes

```bash
python3 -m unittest discover -s bridge/tests -v
```
