import { NAME_SOURCE_LABELS, NameSource } from './device.models';
import { EVENT_TYPE_LABELS, KnownEventType, TimelineEvent } from './event.models';
import { ServiceInfo, describeService } from './scan.models';

/** The label for a type, falling back to the raw type for unknown ones. */
export function eventTypeLabel(type: string): string {
  return EVENT_TYPE_LABELS[type as KnownEventType] ?? type;
}

/**
 * One line saying what happened, built from the payload. Payload fields are
 * read defensively: an older or newer schema version must not break the
 * timeline, it only gets a plainer description.
 */
export function describeEvent(event: TimelineEvent, showTransition = false): string {
  const p = event.payload ?? {};
  const text = (key: string): string | null => (typeof p[key] === 'string' ? p[key] : null);
  const where = [text('ip'), text('interface') && `on ${text('interface')}`]
    .filter(Boolean)
    .join(' ');

  switch (event.type) {
    case 'device.discovered':
      return `First seen${where ? ` at ${where}` : ''}${p['baseline'] === true ? ' (part of the baseline)' : ''}.`;
    case 'device.online':
      return `Answered again${where ? ` at ${where}` : ''}.`;
    case 'device.offline': {
      const evidence = offlineEvidence(event);
      if (!evidence) return 'Marked offline.';
      const { missed, silent } = evidence;
      if (missed === null) {
        return silent === null
          ? 'Marked offline.'
          : `Marked offline after ${duration(silent)} of silence.`;
      }
      const silence = silent === null ? '' : `, silent for ${duration(silent)}`;
      return `Marked offline after ${missed} missed scan${missed === 1 ? '' : 's'}${silence}.`;
    }
    case 'device.named': {
      const from = text('from');
      const to = text('to');
      const source = text('source') as NameSource | null;
      const via =
        source && NAME_SOURCE_LABELS[source] ? ` (from ${NAME_SOURCE_LABELS[source]})` : '';
      return from && to ? `Renamed from "${from}" to "${to}"${via}.` : 'Name changed.';
    }
    case 'scan.completed': {
      const ports = Array.isArray(p['open_ports'])
        ? p['open_ports'].filter((n): n is number => typeof n === 'number')
        : null;
      const found =
        ports === null
          ? ''
          : ports.length
            ? `: open ${ports.length === 1 ? 'port' : 'ports'} ${ports.join(', ')}`
            : ': no open ports';
      return `${profileName(text('profile'))} scan of ${text('target') ?? 'the device'}${found}.`;
    }
    case 'scan.failed': {
      const outcome = text('outcome');
      const how =
        outcome === 'cancelled'
          ? 'was cancelled'
          : outcome === 'timed_out'
            ? 'timed out'
            : 'failed';
      const error = outcome === 'failed' && text('error') ? `: ${text('error')}` : '';
      return `${profileName(text('profile'))} scan of ${text('target') ?? 'the device'} ${how}${error}.`;
    }
    case 'port.opened':
    case 'port.closed': {
      const port = portName(p);
      if (showTransition && port && event.schema_version === 1) {
        const transition = event.type === 'port.opened' ? 'closed to open' : 'open to closed';
        return `Port ${port} changed from ${transition} (${describeService(p['service'] as ServiceInfo)}).`;
      }
      const verb = event.type === 'port.opened' ? 'opened' : 'closed';
      return `${port ? `Port ${port}` : 'A port'} ${verb} (${describeService(p['service'] as ServiceInfo)}) since the previous scan.`;
    }
    case 'service.changed': {
      const port = portName(p);
      return `${port ? `Port ${port}` : 'A port'} changed from ${describeService(p['before'] as ServiceInfo)} to ${describeService(p['after'] as ServiceInfo)}.`;
    }
    default:
      return eventTypeLabel(event.type);
  }
}

/** "80/tcp" from a port event's payload, or null. */
function portName(p: Record<string, unknown>): string | null {
  return typeof p['port'] === 'number' && typeof p['protocol'] === 'string'
    ? `${p['port']}/${p['protocol']}`
    : null;
}

/** "Quick", "Service", "Full", or "Port" for an unknown profile. */
function profileName(profile: string | null): string {
  return profile ? profile.charAt(0).toUpperCase() + profile.slice(1) : 'Port';
}

function count(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max
    ? value
    : null;
}

function reaches(value: number | null, minimum: number | null): boolean | null {
  return value === null || minimum === null ? null : value >= minimum;
}

/** Interpret only the figures saved in a known event. Missing values stay missing. */
export function offlineEvidence(event: TimelineEvent) {
  if (event.type !== 'device.offline' || event.schema_version !== 1) return null;
  const p = event.payload ?? {};
  const policy = p['policy'];
  const missed = count(p['missed_scans']);
  const silent = count(p['silent_for_secs']);
  // The v1 policy stores a u32. Current configuration limits can change.
  const minimumScans =
    policy && typeof policy === 'object' && 'offline_after_missed_scans' in policy
      ? count(policy.offline_after_missed_scans, 1, 0xffff_ffff)
      : null;
  const minimumSeconds =
    policy && typeof policy === 'object' && 'offline_after_secs' in policy
      ? count(policy.offline_after_secs)
      : null;
  // A known shortfall rules out the conjunction even when the other pair is missing.
  const scansMet = reaches(missed, minimumScans);
  const timeMet = reaches(silent, minimumSeconds);
  const met = scansMet === false || timeMet === false ? false : scansMet && timeMet;
  return { missed, silent, minimumScans, minimumSeconds, met };
}

/** Preserve every recorded second, including near a policy boundary. */
export function duration(seconds: number): string {
  const parts: string[] = [];
  for (const [size, unit] of [
    [86400, 'd'],
    [3600, 'h'],
    [60, 'min'],
    [1, 's'],
  ] as const) {
    const whole = Math.floor(seconds / size);
    if (whole) parts.push(`${whole} ${unit}`);
    seconds %= size;
  }
  return parts.join(' ') || '0 s';
}
