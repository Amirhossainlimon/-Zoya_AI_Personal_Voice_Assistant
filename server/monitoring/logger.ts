import crypto from "crypto";

export type LogLevel = "info" | "warn" | "error";

export interface StructuredLogEntry {
  timestamp: string;
  level: LogLevel;
  scope: string;
  event: string;
  traceId?: string;
  durationMs?: number;
  meta?: Record<string, unknown>;
}

export interface MetricSummary {
  count: number;
  errors: number;
  avgMs: number;
  lastMs: number;
  maxMs: number;
}

const REDACTED_KEY_PATTERN =
  /(api[-_]?key|token|secret|password|authorization|cookie|credential)/i;

const MAX_LOG_ENTRIES = 200;
const logBuffer: StructuredLogEntry[] = [];
const metricBuckets = new Map<
  string,
  { count: number; errors: number; totalMs: number; lastMs: number; maxMs: number }
>();

export function createTraceId(): string {
  return crypto.randomBytes(6).toString("hex");
}

function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 4) return "[truncated]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    return value.length > 500 ? `${value.slice(0, 500)}…` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => redactValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (REDACTED_KEY_PATTERN.test(k)) {
        out[k] = "[redacted]";
      } else {
        out[k] = redactValue(v, depth + 1);
      }
    }
    return out;
  }
  return String(value);
}

export function emitLog(
  level: LogLevel,
  scope: string,
  event: string,
  options?: {
    traceId?: string;
    durationMs?: number;
    meta?: Record<string, unknown>;
  }
): StructuredLogEntry {
  const entry: StructuredLogEntry = {
    timestamp: new Date().toISOString(),
    level,
    scope,
    event,
    ...(options?.traceId ? { traceId: options.traceId } : {}),
    ...(typeof options?.durationMs === "number"
      ? { durationMs: Math.round(options.durationMs) }
      : {}),
    ...(options?.meta
      ? { meta: redactValue(options.meta) as Record<string, unknown> }
      : {}),
  };

  logBuffer.unshift(entry);
  if (logBuffer.length > MAX_LOG_ENTRIES) {
    logBuffer.length = MAX_LOG_ENTRIES;
  }

  const line = JSON.stringify(entry);
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.log(line);
  }

  return entry;
}

export function recordMetric(name: string, durationMs: number, ok: boolean): void {
  const safeDuration = Math.max(0, Math.round(durationMs));
  const current = metricBuckets.get(name) ?? {
    count: 0,
    errors: 0,
    totalMs: 0,
    lastMs: 0,
    maxMs: 0,
  };
  current.count += 1;
  if (!ok) current.errors += 1;
  current.totalMs += safeDuration;
  current.lastMs = safeDuration;
  if (safeDuration > current.maxMs) current.maxMs = safeDuration;
  metricBuckets.set(name, current);
}

export function getDiagnosticsSnapshot(): {
  uptimeSeconds: number;
  recentLogs: StructuredLogEntry[];
  metrics: Record<string, MetricSummary>;
} {
  const metrics: Record<string, MetricSummary> = {};
  for (const [key, bucket] of metricBuckets.entries()) {
    metrics[key] = {
      count: bucket.count,
      errors: bucket.errors,
      avgMs: bucket.count > 0 ? Math.round(bucket.totalMs / bucket.count) : 0,
      lastMs: bucket.lastMs,
      maxMs: bucket.maxMs,
    };
  }
  return {
    uptimeSeconds: Math.round(process.uptime()),
    recentLogs: logBuffer.slice(0, 50),
    metrics,
  };
}

export function resetDiagnosticsForTests(): void {
  logBuffer.length = 0;
  metricBuckets.clear();
}
