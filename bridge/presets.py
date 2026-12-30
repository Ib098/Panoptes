"""Catálogo fechado de presets BRG-01..BRG-08 da Ponte Local Panoptes (shell=False)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from security import (
    SecurityValidationError,
    redact_set_cookie_values,
    resolve_and_verify_public_host,
    strip_ansi_and_controls,
    validate_public_hostname_or_ip,
    validate_public_url,
)

MAX_CONCURRENCY = 2
MAX_CURL_HOPS = 5
MAX_WHOIS_LINES = 400


@dataclass(frozen=True)
class PresetSpec:
    id: str
    tool: str
    label: str
    timeout_sec: int
    max_output_bytes: int
    candidates: tuple[str, ...]


PRESET_SPECS: dict[str, PresetSpec] = {
    "BRG-01": PresetSpec(
        id="BRG-01",
        tool="nmap",
        label="Portas Top 100 + Versões",
        timeout_sec=60,
        max_output_bytes=131072,
        candidates=("nmap",),
    ),
    "BRG-02": PresetSpec(
        id="BRG-02",
        tool="whatweb",
        label="Fingerprint HTTP Leve (-a 1)",
        timeout_sec=45,
        max_output_bytes=65536,
        candidates=("whatweb",),
    ),
    "BRG-03": PresetSpec(
        id="BRG-03",
        tool="whois",
        label="WHOIS Domínio/IP",
        timeout_sec=15,
        max_output_bytes=65536,
        candidates=("whois", "whois64") if os.name == "nt" else ("whois",),
    ),
    "BRG-04": PresetSpec(
        id="BRG-04",
        tool="dig",
        label="DNS (A/AAAA/MX/NS/TXT/DMARC)",
        timeout_sec=15,
        max_output_bytes=65536,
        candidates=("dig",),
    ),
    "BRG-05": PresetSpec(
        id="BRG-05",
        tool="curl",
        label="Headers HTTP + Redirects (-sIL seguro)",
        timeout_sec=15,
        max_output_bytes=65536,
        candidates=("curl",),
    ),
    "BRG-06": PresetSpec(
        id="BRG-06",
        tool="sslyze",
        label="TLS/Certificado/Protocolos/Cifras (leitura)",
        timeout_sec=60,
        max_output_bytes=131072,
        candidates=("sslyze",),
    ),
    "BRG-07": PresetSpec(
        id="BRG-07",
        tool="dnstwist",
        label="Typosquatting / Variações de Marca (--registered)",
        timeout_sec=60,
        max_output_bytes=65536,
        candidates=("dnstwist",),
    ),
    "BRG-08": PresetSpec(
        id="BRG-08",
        tool="tcptraceroute",
        label="Diagnóstico de Rota TCP (porta 443)",
        timeout_sec=30,
        max_output_bytes=65536,
        candidates=("tcptraceroute",),
    ),
}

ALLOWED_PRESET_IDS = frozenset(PRESET_SPECS.keys())


class ConcurrencyLimitError(RuntimeError):
    """Retorna 429 quando o semáforo de concorrência está cheio."""


class ToolUnavailableError(RuntimeError):
    """Retorna 503 quando o binário do preset não está no PATH."""


def find_preset_binary(preset_id: str) -> str | None:
    spec = PRESET_SPECS.get(preset_id)
    if not spec:
        return None
    for candidate in spec.candidates:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def get_capabilities() -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for preset_id, spec in PRESET_SPECS.items():
        result[preset_id] = {
            "id": spec.id,
            "tool": spec.tool,
            "label": spec.label,
            "available": find_preset_binary(preset_id) is not None,
            "timeoutSec": spec.timeout_sec,
            "maxOutputBytes": spec.max_output_bytes,
        }
    return result


class PresetRunner:
    def __init__(self, max_concurrency: int = MAX_CONCURRENCY) -> None:
        self.max_concurrency = max_concurrency
        self._semaphore = threading.BoundedSemaphore(max_concurrency)
        self._active_lock = threading.Lock()
        self._active_jobs = 0

    @property
    def active_jobs(self) -> int:
        with self._active_lock:
            return self._active_jobs

    def _run_capped_process(
        self,
        args: list[str],
        timeout_sec: float,
        max_bytes: int,
    ) -> tuple[int, str, str, bool, bool]:
        """Executa processo com shell=False, timeout rígido e leitura limitada."""
        proc = subprocess.Popen(
            args,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        truncated = False
        timed_out = False
        stop_lock = threading.Lock()

        def _drain_stream(stream: Any, target: bytearray, cap: int, mark_trunc: bool) -> None:
            nonlocal truncated
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    remaining = cap - len(target)
                    if remaining <= 0:
                        if mark_trunc:
                            with stop_lock:
                                truncated = True
                            try:
                                proc.terminate()
                            except OSError:
                                pass
                        break
                    if len(chunk) > remaining:
                        target.extend(chunk[:remaining])
                        if mark_trunc:
                            with stop_lock:
                                truncated = True
                            try:
                                proc.terminate()
                            except OSError:
                                pass
                        break
                    target.extend(chunk)
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(
            target=_drain_stream,
            args=(proc.stdout, stdout_buf, max_bytes, True),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_drain_stream,
            args=(proc.stderr, stderr_buf, min(max_bytes, 16384), False),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        try:
            exit_code = proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass
            exit_code = proc.wait(timeout=5)

        t_out.join(timeout=2)
        t_err.join(timeout=2)

        if truncated and proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass

        out_text = strip_ansi_and_controls(stdout_buf.decode("utf-8", errors="replace"))
        err_text = strip_ansi_and_controls(stderr_buf.decode("utf-8", errors="replace"))
        return exit_code, out_text, err_text, timed_out, truncated

    def _run_brg_01_nmap(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        clean_target = validate_public_hostname_or_ip(target, allow_ip=True)
        resolved_ips = resolve_and_verify_public_host(clean_target)
        nmap_target = resolved_ips[0] if resolved_ips else clean_target
        args = [
            binary,
            "-sT",
            "-Pn",
            "--top-ports",
            "100",
            "-sV",
            "--version-light",
            "-T3",
            "--max-retries",
            "2",
            "--host-timeout",
            "45s",
            "--",
            nmap_target,
        ]
        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        return {
            "target": clean_target,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
        }

    def _run_brg_02_whatweb(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        clean_url, host = validate_public_url(target)
        resolve_and_verify_public_host(host)
        args = [
            binary,
            "-a",
            "1",
            "--color=never",
            "--no-errors",
            "--open-timeout",
            "10",
            "--read-timeout",
            "10",
            "--follow-redirect=never",
            "--max-redirects=0",
            "--",
            clean_url,
        ]
        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        return {
            "target": clean_url,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
        }

    def _run_brg_03_whois(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        clean_target = validate_public_hostname_or_ip(target, allow_ip=True)
        # Se for IP, confirma que é público (hostname é resolvido pelo servidor whois)
        resolve_and_verify_public_host(clean_target) if re.match(r"^[0-9a-fA-F:.]+$", clean_target) else None

        if os.name == "nt":
            args = [binary, "-nobanner", clean_target]
        else:
            args = [binary, "--", clean_target]

        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        lines = out.splitlines()
        if len(lines) > MAX_WHOIS_LINES:
            out = "\n".join(lines[:MAX_WHOIS_LINES])
            truncated = True

        return {
            "target": clean_target,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
        }

    def _run_brg_04_dig(
        self,
        binary: str,
        target: str,
        root_domain: str | None,
        spec: PresetSpec,
    ) -> dict[str, Any]:
        hostname = validate_public_hostname_or_ip(target, allow_ip=False)
        clean_root = (
            validate_public_hostname_or_ip(root_domain, allow_ip=False)
            if root_domain
            else hostname
        )

        queries = [
            (hostname, "A"),
            (hostname, "AAAA"),
            (clean_root, "MX"),
            (clean_root, "NS"),
            (clean_root, "TXT"),
            (f"_dmarc.{clean_root}", "TXT"),
        ]

        deadline = time.monotonic() + spec.timeout_sec
        sections: list[str] = []
        err_parts: list[str] = []
        timed_out = False
        truncated = False
        exit_code = 0
        has_spf = False
        has_dmarc = False
        total_bytes = 0

        for qname, qtype in queries:
            remaining = deadline - time.monotonic()
            if remaining <= 0.2:
                timed_out = True
                break
            args = [
                binary,
                "+noall",
                "+answer",
                "+tries=2",
                "+time=4",
                qname,
                qtype,
            ]
            code, out, err, q_timeout, q_trunc = self._run_capped_process(
                args, min(remaining, 6.0), max(1024, spec.max_output_bytes - total_bytes)
            )
            if code != 0 and exit_code == 0:
                exit_code = code
            if q_timeout:
                timed_out = True
            if q_trunc:
                truncated = True
            if err.strip():
                err_parts.append(f"[{qtype} {qname}] {err.strip()}")

            body = out.strip()
            if qtype == "TXT" and not qname.startswith("_dmarc.") and "v=spf1" in body.lower():
                has_spf = True
            if qtype == "TXT" and qname.startswith("_dmarc.") and "v=dmarc1" in body.lower():
                has_dmarc = True

            section = f"=== {qtype} {qname} ===\n{body or '(sem registros)'}"
            total_bytes += len(section.encode("utf-8"))
            if total_bytes > spec.max_output_bytes:
                truncated = True
                break
            sections.append(section)

        return {
            "target": hostname,
            "exitCode": exit_code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": "\n\n".join(sections),
            "stderr": "\n".join(err_parts),
            "summary": {
                "hasSpf": has_spf,
                "hasDmarc": has_dmarc,
                "queriesExecuted": len(sections),
            },
        }

    @staticmethod
    def _format_curl_resolve(url: str, host: str, ip: str) -> str:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        clean_ip = ip.strip().strip("[]")
        formatted_ip = f"[{clean_ip}]" if ":" in clean_ip else clean_ip
        clean_host = host.strip().strip("[]")
        return f"{clean_host}:{port}:{formatted_ip}"

    def _run_brg_05_curl(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        current_url, current_host = validate_public_url(target)
        resolved_ips = resolve_and_verify_public_host(current_host)
        current_ip = resolved_ips[0] if resolved_ips else None

        deadline = time.monotonic() + spec.timeout_sec
        sections: list[str] = []
        err_parts: list[str] = []
        timed_out = False
        truncated = False
        exit_code = 0
        final_status: int | None = None
        enforces_https = current_url.lower().startswith("https://")
        total_bytes = 0
        hops = 0

        for hop in range(1, MAX_CURL_HOPS + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0.2:
                timed_out = True
                break

            args = [
                binary,
                "-s",
                "-S",
                "-I",
                "--max-redirs",
                "0",
                "--connect-timeout",
                "8",
                "--max-time",
                "12",
                "--proto",
                "=http,https",
            ]
            if current_ip:
                args.extend(["--resolve", self._format_curl_resolve(current_url, current_host, current_ip)])
            args.extend(["--", current_url])
            code, out, err, h_timeout, h_trunc = self._run_capped_process(
                args, min(remaining, 12.0), max(1024, spec.max_output_bytes - total_bytes)
            )
            hops = hop
            if code != 0:
                exit_code = code
            if h_timeout:
                timed_out = True
            if h_trunc:
                truncated = True
            if err.strip():
                err_parts.append(err.strip())

            # Redige valores de Set-Cookie antes de armazenar/retornar
            safe_out = redact_set_cookie_values(out).strip()
            section = f"--- Hop {hop}: {current_url} ---\n{safe_out}"
            total_bytes += len(section.encode("utf-8"))
            if total_bytes > spec.max_output_bytes:
                truncated = True
                break
            sections.append(section)

            # Extrai status HTTP e header Location
            status_code: int | None = None
            location: str | None = None
            for line in safe_out.splitlines():
                if status_code is None:
                    m = re.match(r"^HTTP/\S+\s+(\d{3})", line.strip())
                    if m:
                        status_code = int(m.group(1))
                loc_match = re.match(r"^location\s*:\s*(.+)$", line.strip(), re.IGNORECASE)
                if loc_match:
                    location = loc_match.group(1).strip()

            final_status = status_code
            if status_code in (301, 302, 303, 307, 308) and location:
                next_raw = urllib.parse.urljoin(current_url, location)
                try:
                    next_url, next_host = validate_public_url(next_raw)
                    next_ips = resolve_and_verify_public_host(next_host)
                except SecurityValidationError as exc:
                    sections.append(f"[Bloqueado anti-SSRF no redirecionamento]: {exc}")
                    break
                if next_url.lower().startswith("https://"):
                    enforces_https = True
                current_url = next_url
                current_host = next_host
                current_ip = next_ips[0] if next_ips else None
                continue
            break

        return {
            "target": target,
            "exitCode": exit_code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": "\n\n".join(sections),
            "stderr": "\n".join(err_parts),
            "summary": {
                "hops": hops,
                "finalStatus": final_status,
                "enforcesHttps": enforces_https,
            },
        }

    def _run_brg_06_sslyze(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        clean_host = validate_public_hostname_or_ip(target, allow_ip=False)
        resolve_and_verify_public_host(clean_host)
        args = [
            binary,
            "--certinfo",
            "--sslv2",
            "--sslv3",
            "--tlsv1",
            "--tlsv1_1",
            "--tlsv1_2",
            "--tlsv1_3",
            "--",
            f"{clean_host}:443",
        ]
        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        return {
            "target": clean_host,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
        }

    def _run_brg_07_dnstwist(
        self,
        binary: str,
        target: str,
        root_domain: str | None,
        spec: PresetSpec,
    ) -> dict[str, Any]:
        raw_domain = root_domain if root_domain else target
        clean_root = validate_public_hostname_or_ip(raw_domain, allow_ip=False)
        resolve_and_verify_public_host(clean_root)
        args = [
            binary,
            "--registered",
            "--format",
            "list",
            clean_root,
        ]
        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        return {
            "target": clean_root,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
        }

    def _run_brg_08_tcptraceroute(self, binary: str, target: str, spec: PresetSpec) -> dict[str, Any]:
        clean_target = validate_public_hostname_or_ip(target, allow_ip=True)
        resolved_ips = resolve_and_verify_public_host(clean_target)
        trace_ip = resolved_ips[0] if resolved_ips else clean_target
        args = [
            binary,
            "-m",
            "20",
            "-q",
            "1",
            trace_ip,
            "443",
        ]
        code, out, err, timed_out, truncated = self._run_capped_process(
            args, spec.timeout_sec, spec.max_output_bytes
        )
        return {
            "target": clean_target,
            "exitCode": code,
            "timedOut": timed_out,
            "truncated": truncated,
            "output": out,
            "stderr": err,
            "summary": {
                "resolvedIp": trace_ip,
                "port": 443,
            },
        }

    def run(
        self,
        preset_id: str,
        target: str,
        root_domain: str | None = None,
    ) -> dict[str, Any]:
        if preset_id not in ALLOWED_PRESET_IDS:
            raise SecurityValidationError("Preset inválido ou não autorizado.")

        spec = PRESET_SPECS[preset_id]
        binary = find_preset_binary(preset_id)
        if not binary:
            raise ToolUnavailableError(f"Ferramenta '{spec.tool}' não encontrada no PATH local.")

        if not self._semaphore.acquire(blocking=False):
            raise ConcurrencyLimitError("Limite de 2 execuções simultâneas atingido.")

        with self._active_lock:
            self._active_jobs += 1

        started = time.monotonic()
        try:
            if preset_id == "BRG-01":
                payload = self._run_brg_01_nmap(binary, target, spec)
            elif preset_id == "BRG-02":
                payload = self._run_brg_02_whatweb(binary, target, spec)
            elif preset_id == "BRG-03":
                payload = self._run_brg_03_whois(binary, target, spec)
            elif preset_id == "BRG-04":
                payload = self._run_brg_04_dig(binary, target, root_domain, spec)
            elif preset_id == "BRG-05":
                payload = self._run_brg_05_curl(binary, target, spec)
            elif preset_id == "BRG-06":
                payload = self._run_brg_06_sslyze(binary, target, spec)
            elif preset_id == "BRG-07":
                payload = self._run_brg_07_dnstwist(binary, target, root_domain, spec)
            else:
                payload = self._run_brg_08_tcptraceroute(binary, target, spec)

            duration_ms = int((time.monotonic() - started) * 1000)
            return {
                "ok": True,
                "presetId": spec.id,
                "tool": spec.tool,
                "durationMs": duration_ms,
                **payload,
            }
        finally:
            with self._active_lock:
                self._active_jobs -= 1
            self._semaphore.release()


def get_runtime_platform() -> str:
    return sys.platform
