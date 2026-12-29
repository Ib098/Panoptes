"""Servidor HTTP local opcional da extensão Panoptes (bind estrito em 127.0.0.1)."""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from presets import (
    ALLOWED_PRESET_IDS,
    ConcurrencyLimitError,
    PresetRunner,
    ToolUnavailableError,
    get_capabilities,
)
from security import (
    BIND_HOST,
    DEFAULT_PORT,
    MAX_PAYLOAD_BYTES,
    TOKEN_HEADER,
    SecurityValidationError,
    validate_host_header,
    validate_origin_header,
    validate_port,
    verify_token,
)

BRIDGE_VERSION = "1.0.0"
ALLOWED_RUN_KEYS = frozenset({"presetId", "target", "rootDomain"})


def create_bridge_server(
    port: int = DEFAULT_PORT,
    token: str | None = None,
    allowed_extension_id: str | None = None,
    runner: PresetRunner | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    valid_port = validate_port(port) if port != 0 else 0
    active_token = token or secrets.token_urlsafe(32)
    active_runner = runner or PresetRunner()

    class PanoptesBridgeHandler(BaseHTTPRequestHandler):
        server_version = "PanoptesBridge/1.0"
        sys_version = ""
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:
            # Evita vazamento de token ou URLs sensíveis em logs verbosos.
            return

        def _send_json(
            self,
            status_code: int,
            body: dict[str, Any],
            cors_origin: str | None = None,
        ) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if cors_origin:
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    f"Content-Type, {TOKEN_HEADER}",
                )
            self.end_headers()
            self.wfile.write(raw)

        def _check_host_and_origin(self) -> tuple[bool, str | None]:
            bound_port = self.server.server_address[1]
            if not validate_host_header(self.headers.get("Host"), bound_port):
                self._send_json(403, {"ok": False, "error": "Host header inválido."})
                return False, None

            allowed, cors_origin = validate_origin_header(
                self.headers.get("Origin"),
                allowed_extension_id,
            )
            if not allowed:
                self._send_json(403, {"ok": False, "error": "Origin não autorizada."})
                return False, None

            return True, cors_origin

        def _check_auth(self, cors_origin: str | None) -> bool:
            provided = self.headers.get(TOKEN_HEADER)
            if not verify_token(provided, active_token):
                self._send_json(
                    401,
                    {"ok": False, "error": "Unauthorized"},
                    cors_origin=cors_origin,
                )
                return False
            return True

        def do_OPTIONS(self) -> None:
            ok, cors_origin = self._check_host_and_origin()
            if not ok:
                return
            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if cors_origin:
                self.send_header("Access-Control-Allow-Origin", cors_origin)
                self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    f"Content-Type, {TOKEN_HEADER}",
                )
            self.end_headers()

        def do_GET(self) -> None:
            ok, cors_origin = self._check_host_and_origin()
            if not ok:
                return
            if not self._check_auth(cors_origin):
                return

            if self.path == "/health":
                bound_port = self.server.server_address[1]
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "panoptes-local-bridge",
                        "version": BRIDGE_VERSION,
                        "platform": sys.platform,
                        "pythonVersion": sys.version.split()[0],
                        "host": BIND_HOST,
                        "port": bound_port,
                        "maxConcurrency": active_runner.max_concurrency,
                        "activeJobs": active_runner.active_jobs,
                    },
                    cors_origin=cors_origin,
                )
                return

            if self.path == "/capabilities":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "platform": sys.platform,
                        "presets": get_capabilities(),
                    },
                    cors_origin=cors_origin,
                )
                return

            self._send_json(404, {"ok": False, "error": "Rota não encontrada."}, cors_origin=cors_origin)

        def do_POST(self) -> None:
            ok, cors_origin = self._check_host_and_origin()
            if not ok:
                return
            if not self._check_auth(cors_origin):
                return

            if self.path != "/recon/run":
                self._send_json(404, {"ok": False, "error": "Rota não encontrada."}, cors_origin=cors_origin)
                return

            content_type = self.headers.get("Content-Type", "")
            if "application/json" not in content_type.lower():
                self._send_json(
                    400,
                    {"ok": False, "error": "Content-Type deve ser application/json."},
                    cors_origin=cors_origin,
                )
                return

            content_length_raw = self.headers.get("Content-Length")
            if not content_length_raw or not content_length_raw.isdigit():
                self._send_json(
                    413,
                    {"ok": False, "error": "Content-Length obrigatório."},
                    cors_origin=cors_origin,
                )
                return

            content_length = int(content_length_raw)
            if content_length <= 0 or content_length > MAX_PAYLOAD_BYTES:
                self._send_json(
                    413,
                    {"ok": False, "error": f"Payload deve ter entre 1 e {MAX_PAYLOAD_BYTES} bytes."},
                    cors_origin=cors_origin,
                )
                return

            raw_body = self.rfile.read(content_length)
            try:
                data = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(
                    400,
                    {"ok": False, "error": "JSON inválido."},
                    cors_origin=cors_origin,
                )
                return

            if not isinstance(data, dict):
                self._send_json(
                    400,
                    {"ok": False, "error": "Payload deve ser um objeto JSON."},
                    cors_origin=cors_origin,
                )
                return

            unknown_keys = set(data.keys()) - ALLOWED_RUN_KEYS
            if unknown_keys:
                self._send_json(
                    400,
                    {"ok": False, "error": "Campos desconhecidos no payload."},
                    cors_origin=cors_origin,
                )
                return

            preset_id = data.get("presetId")
            target = data.get("target")
            root_domain = data.get("rootDomain")

            if not isinstance(preset_id, str) or preset_id not in ALLOWED_PRESET_IDS:
                self._send_json(
                    400,
                    {"ok": False, "error": "presetId inválido."},
                    cors_origin=cors_origin,
                )
                return

            if not isinstance(target, str):
                self._send_json(
                    400,
                    {"ok": False, "error": "target deve ser uma string."},
                    cors_origin=cors_origin,
                )
                return

            if root_domain is not None and not isinstance(root_domain, str):
                self._send_json(
                    400,
                    {"ok": False, "error": "rootDomain deve ser uma string."},
                    cors_origin=cors_origin,
                )
                return

            try:
                result = active_runner.run(preset_id, target, root_domain)
                self._send_json(200, result, cors_origin=cors_origin)
            except SecurityValidationError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)}, cors_origin=cors_origin)
            except ConcurrencyLimitError as exc:
                self._send_json(429, {"ok": False, "error": str(exc)}, cors_origin=cors_origin)
            except ToolUnavailableError as exc:
                self._send_json(503, {"ok": False, "error": str(exc)}, cors_origin=cors_origin)
            except Exception:
                self._send_json(
                    500,
                    {"ok": False, "error": "Erro interno ao executar o preset."},
                    cors_origin=cors_origin,
                )

    server = ThreadingHTTPServer((BIND_HOST, valid_port), PanoptesBridgeHandler)
    return server, active_token


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Ponte Local Opcional Panoptes (bind estrito em 127.0.0.1)."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Porta local entre 1024 e 65535 (padrão: {DEFAULT_PORT}).",
    )
    parser.add_argument(
        "--allow-extension-id",
        type=str,
        default=None,
        help="Opcional: restringir Origin a um único ID de extensão Chrome (32 chars a-p).",
    )
    args = parser.parse_args()

    try:
        server, token = create_bridge_server(
            port=args.port,
            allowed_extension_id=args.allow_extension_id,
        )
    except SecurityValidationError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        sys.exit(2)

    bound_port = server.server_address[1]
    print("=" * 60)
    print("Panoptes Local Bridge (Opcional) — Iniciada")
    print(f"Endereço : http://{BIND_HOST}:{bound_port}")
    print(f"Token    : {token}")
    print("Aviso    : Copie este token nas Configurações da extensão.")
    print("           Ele não é salvo em disco e muda a cada execução.")
    print("=" * 60)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrando Panoptes Local Bridge...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
