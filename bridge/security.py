"""Camada de segurança da Ponte Local Opcional Panoptes (127.0.0.1)."""

from __future__ import annotations

import hmac
import ipaddress
import re
import socket
import urllib.parse
from typing import Callable

BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MIN_PORT = 1024
MAX_PORT = 65535
MAX_PAYLOAD_BYTES = 4096

TOKEN_HEADER = "X-Panoptes-Token"
ALLOWED_EXTENSION_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})$")
SHELL_META_RE = re.compile(r"[;|&$`(){}\[\]<>\\'\"\s\x00-\x1f\x7f]")
FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".home.arpa",
    ".arpa",
)
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
ULA_V6 = ipaddress.ip_network("fc00::/7")
LINK_LOCAL_V6 = ipaddress.ip_network("fe80::/10")

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
SET_COOKIE_LINE_RE = re.compile(
    r"^(set-cookie\s*:\s*)([^=;\r\n]+)=([^;\r\n]*)(.*)$",
    re.IGNORECASE,
)


class SecurityValidationError(ValueError):
    """Erro determinístico de validação de segurança / anti-SSRF."""


def validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool):
        raise SecurityValidationError("Porta inválida.")
    if port < MIN_PORT or port > MAX_PORT:
        raise SecurityValidationError(f"Porta deve estar entre {MIN_PORT} e {MAX_PORT}.")
    return port


def verify_token(provided: str | None, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.strip().encode("utf-8"), expected.encode("utf-8"))


def validate_host_header(host_header: str | None, bound_port: int) -> bool:
    if not host_header:
        return False
    expected = f"{BIND_HOST}:{bound_port}"
    return host_header.strip().lower() == expected.lower()


def validate_origin_header(
    origin_header: str | None,
    allowed_extension_id: str | None = None,
) -> tuple[bool, str | None]:
    """Retorna (permitido, origin_para_cors).

    - Origin ausente (Service Worker MV3 / CLI local): permitido sem cabeçalho CORS.
    - Origin presente: aceita apenas chrome-extension://[a-p]{32} (e ID exato se configurado).
    """
    if origin_header is None:
        return True, None

    cleaned = origin_header.strip()
    match = ALLOWED_EXTENSION_ORIGIN_RE.match(cleaned)
    if not match:
        return False, None

    ext_id = match.group(1)
    if allowed_extension_id and ext_id != allowed_extension_id.strip():
        return False, None

    return True, cleaned


def is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip().strip("[]"))
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in CGNAT_NETWORK or addr in LINK_LOCAL_V4:
            return False
    elif isinstance(addr, ipaddress.IPv6Address):
        if addr in ULA_V6 or addr in LINK_LOCAL_V6:
            return False

    return True


def _reject_unsafe_chars(raw: str) -> str:
    if not isinstance(raw, str):
        raise SecurityValidationError("Alvo inválido.")
    value = raw.strip()
    if not value:
        raise SecurityValidationError("Alvo vazio.")
    if value.startswith("-") or value.startswith("/"):
        raise SecurityValidationError("Alvo não pode começar com '-' ou '/'.")
    if SHELL_META_RE.search(value):
        raise SecurityValidationError("Alvo contém caracteres não permitidos.")
    return value


def validate_public_hostname_or_ip(raw_target: str, allow_ip: bool = True) -> str:
    value = _reject_unsafe_chars(raw_target).rstrip(".").lower()

    if value == "localhost" or any(value.endswith(sfx) for sfx in BLOCKED_HOST_SUFFIXES):
        raise SecurityValidationError("Host local ou interno bloqueado (anti-SSRF).")

    # Verifica se é IP literal
    unwrapped = value.strip("[]")
    try:
        ipaddress.ip_address(unwrapped)
        if not allow_ip:
            raise SecurityValidationError("Este preset exige um hostname válido, não um IP puro.")
        if not is_public_ip(unwrapped):
            raise SecurityValidationError("IP privado ou reservado bloqueado (anti-SSRF).")
        return unwrapped
    except ValueError:
        pass

    if not FQDN_RE.match(value):
        raise SecurityValidationError("Hostname inválido.")

    return value


def validate_public_url(raw_url: str) -> tuple[str, str]:
    """Valida URL HTTP/HTTPS pública e retorna (url_normalizada, hostname)."""
    value = _reject_unsafe_chars(raw_url)
    parsed = urllib.parse.urlsplit(value)

    if parsed.scheme.lower() not in ("http", "https"):
        raise SecurityValidationError("Apenas esquemas http:// e https:// são permitidos.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Credenciais embutidas na URL não são permitidas.")
    if not parsed.hostname:
        raise SecurityValidationError("URL sem hostname válido.")

    host = validate_public_hostname_or_ip(parsed.hostname, allow_ip=True)
    if parsed.port is not None:
        if parsed.port < 1 or parsed.port > 65535:
            raise SecurityValidationError("Porta da URL inválida.")

    return value, host


def resolve_and_verify_public_host(
    hostname: str,
    resolver: Callable[..., list[tuple[object, ...]]] | None = None,
) -> list[str]:
    """Resolve DNS e garante que TODOS os IPs retornados sejam públicos (anti-SSRF)."""
    unwrapped = hostname.strip().strip("[]")
    try:
        ipaddress.ip_address(unwrapped)
        if not is_public_ip(unwrapped):
            raise SecurityValidationError("Alvo privado ou reservado bloqueado (anti-SSRF).")
        return [unwrapped]
    except ValueError:
        pass

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(unwrapped, None)
    except OSError as exc:
        raise SecurityValidationError("Não foi possível resolver o hostname alvo.") from exc

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not isinstance(sockaddr, tuple) or not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise SecurityValidationError(
                "Alvo resolve para endereço privado/interno (proteção anti-SSRF)."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SecurityValidationError("Nenhum endereço IP válido resolvido para o alvo.")

    return resolved_ips


def strip_ansi_and_controls(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    no_ansi = ANSI_ESCAPE_RE.sub("", normalized)
    return CONTROL_CHARS_RE.sub("", no_ansi)


def redact_set_cookie_values(text: str) -> str:
    """Redige valores de Set-Cookie preservando apenas nome e flags."""
    lines: list[str] = []
    for line in text.splitlines():
        match = SET_COOKIE_LINE_RE.match(line)
        if match:
            prefix, name, _value, rest = match.groups()
            lines.append(f"{prefix}{name}=<redacted>{rest}")
        else:
            lines.append(line)
    return "\n".join(lines)
