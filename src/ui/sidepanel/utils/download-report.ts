export type ExportFormat = 'json' | 'md';

const WINDOWS_RESERVED_NAME_REGEX = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function formatTimestamp(now: number): string {
  const d = new Date(now);
  const datePart = `${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}`;
  const timePart = `${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}`;
  return `${datePart}-${timePart}`;
}

export function buildSafeExportFilename(
  hostname: string,
  format: ExportFormat,
  now: number = Date.now()
): string {
  let safeHost = (hostname || '')
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 60);

  if (!safeHost) {
    safeHost = 'alvo';
  }

  if (WINDOWS_RESERVED_NAME_REGEX.test(safeHost)) {
    safeHost = `host-${safeHost}`;
  }

  return `panoptes-${safeHost}-${formatTimestamp(now)}.${format}`;
}

export function triggerReportDownload(
  content: string,
  filename: string,
  format: ExportFormat
): void {
  const mimeType =
    format === 'json' ? 'application/json;charset=utf-8' : 'text/markdown;charset=utf-8';
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  let scheduledRevoke = false;

  try {
    link.href = objectUrl;
    link.download = filename;
    link.rel = 'noopener';
    link.style.display = 'none';
    document.body.appendChild(link);
    link.click();
    window.setTimeout(() => {
      URL.revokeObjectURL(objectUrl);
    }, 1000);
    scheduledRevoke = true;
  } catch (err) {
    if (!scheduledRevoke) {
      URL.revokeObjectURL(objectUrl);
    }
    throw err;
  } finally {
    if (link.parentNode) {
      link.parentNode.removeChild(link);
    }
  }
}
