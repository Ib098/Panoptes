import type {
  BridgePresetCapability,
  BridgeRunResult,
  BridgeStatusReport,
  BridgeToolName,
  LocalBridgeConfig,
  LocalBridgePresetId
} from '../types/audit';

export const ALLOWED_BRIDGE_PRESETS: readonly LocalBridgePresetId[] = [
  'BRG-01',
  'BRG-02',
  'BRG-03',
  'BRG-04',
  'BRG-05',
  'BRG-06',
  'BRG-07',
  'BRG-08'
] as const;

const PRESET_TO_TOOL: Record<LocalBridgePresetId, BridgeToolName> = {
  'BRG-01': 'nmap',
  'BRG-02': 'whatweb',
  'BRG-03': 'whois',
  'BRG-04': 'dig',
  'BRG-05': 'curl',
  'BRG-06': 'sslyze',
  'BRG-07': 'dnstwist',
  'BRG-08': 'tcptraceroute'
};

const STATUS_TIMEOUT_MS = 5_000;
const RUN_TIMEOUT_MS = 85_000;
const MIN_TOKEN_LENGTH = 16;

function buildBaseUrl(port: number): string {
  return `http://127.0.0.1:${port}`;
}

export class BridgeClient {
  public static isValidPresetId(value: string): value is LocalBridgePresetId {
    return (ALLOWED_BRIDGE_PRESETS as readonly string[]).includes(value);
  }

  public static isConfigured(config: LocalBridgeConfig): boolean {
    if (!config.enabled) return false;
    if (config.host !== '127.0.0.1') return false;
    if (!Number.isInteger(config.port) || config.port < 1024 || config.port > 65535) return false;
    return (config.token?.trim().length ?? 0) >= MIN_TOKEN_LENGTH;
  }

  public static async checkStatus(config: LocalBridgeConfig): Promise<BridgeStatusReport> {
    const checkedAt = Date.now();

    // Regra inegociável: zero chamadas de rede quando desligada.
    if (!config.enabled) {
      return {
        enabled: false,
        configured: false,
        online: false,
        host: '127.0.0.1',
        port: config.port,
        checkedAt
      };
    }

    if (!this.isConfigured(config)) {
      return {
        enabled: true,
        configured: false,
        online: false,
        host: '127.0.0.1',
        port: config.port,
        checkedAt,
        error: 'Configure porta (1024-65535) e token válido da ponte local.'
      };
    }

    const baseUrl = buildBaseUrl(config.port);
    const headers: Record<string, string> = {
      'X-Panoptes-Token': config.token!.trim()
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), STATUS_TIMEOUT_MS);

    try {
      const [healthRes, capsRes] = await Promise.all([
        fetch(`${baseUrl}/health`, {
          method: 'GET',
          headers,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
          signal: controller.signal
        }),
        fetch(`${baseUrl}/capabilities`, {
          method: 'GET',
          headers,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
          signal: controller.signal
        })
      ]);

      if (healthRes.status === 401 || capsRes.status === 401) {
        return {
          enabled: true,
          configured: true,
          online: false,
          host: '127.0.0.1',
          port: config.port,
          checkedAt,
          error: 'Token recusado pela ponte local (401 Unauthorized).'
        };
      }

      if (!healthRes.ok || !capsRes.ok) {
        return {
          enabled: true,
          configured: true,
          online: false,
          host: '127.0.0.1',
          port: config.port,
          checkedAt,
          error: `Ponte local respondeu com erro (HTTP ${healthRes.status}/${capsRes.status}).`
        };
      }

      const health = (await healthRes.json()) as {
        version?: string;
        platform?: string;
        maxConcurrency?: number;
        activeJobs?: number;
      };
      const caps = (await capsRes.json()) as {
        presets?: Record<LocalBridgePresetId, BridgePresetCapability>;
      };

      return {
        enabled: true,
        configured: true,
        online: true,
        host: '127.0.0.1',
        port: config.port,
        version: health.version,
        platform: health.platform,
        maxConcurrency: health.maxConcurrency,
        activeJobs: health.activeJobs,
        presets: caps.presets,
        checkedAt
      };
    } catch (err: unknown) {
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      return {
        enabled: true,
        configured: true,
        online: false,
        host: '127.0.0.1',
        port: config.port,
        checkedAt,
        error: isTimeout
          ? 'Timeout ao conectar na ponte local em 127.0.0.1.'
          : 'Ponte local offline ou inacessível em 127.0.0.1.'
      };
    } finally {
      clearTimeout(timer);
    }
  }

  public static async runPreset(
    config: LocalBridgeConfig,
    params: {
      presetId: LocalBridgePresetId;
      target: string;
      origin: string;
      rootDomain?: string;
    }
  ): Promise<BridgeRunResult> {
    if (!this.isConfigured(config)) {
      throw new Error('Ponte local desabilitada ou não configurada.');
    }
    if (!this.isValidPresetId(params.presetId)) {
      throw new Error('Preset inválido.');
    }

    const timeoutMs = RUN_TIMEOUT_MS;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const executedAt = Date.now();
    const baseUrl = buildBaseUrl(config.port);

    try {
      const payload: { presetId: LocalBridgePresetId; target: string; rootDomain?: string } = {
        presetId: params.presetId,
        target: params.target
      };
      if ((params.presetId === 'BRG-04' || params.presetId === 'BRG-07') && params.rootDomain) {
        payload.rootDomain = params.rootDomain;
      }

      const response = await fetch(`${baseUrl}/recon/run`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Panoptes-Token': config.token!.trim()
        },
        body: JSON.stringify(payload),
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
        signal: controller.signal
      });

      const data = (await response.json().catch(() => ({}))) as Partial<BridgeRunResult> & {
        ok?: boolean;
        error?: string;
      };

      if (!response.ok || data.ok === false) {
        throw new Error(data.error || `Falha na ponte local (HTTP ${response.status}).`);
      }

      return {
        presetId: params.presetId,
        tool: data.tool ?? PRESET_TO_TOOL[params.presetId],
        target: data.target ?? params.target,
        origin: params.origin,
        executedAt,
        exitCode: typeof data.exitCode === 'number' ? data.exitCode : 0,
        timedOut: Boolean(data.timedOut),
        truncated: Boolean(data.truncated),
        durationMs: typeof data.durationMs === 'number' ? data.durationMs : Date.now() - executedAt,
        output: typeof data.output === 'string' ? data.output : '',
        stderr: typeof data.stderr === 'string' && data.stderr ? data.stderr : undefined,
        summary: data.summary
      };
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw new Error('Tempo limite excedido aguardando resposta da ponte local.');
      }
      if (err instanceof Error) {
        throw err;
      }
      throw new Error('Erro de comunicação com a ponte local.');
    } finally {
      clearTimeout(timer);
    }
  }
}
