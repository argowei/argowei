import { Device, TRUST_LEVELS } from '../../core/device.models';
import { EventPage, TimelineEvent } from '../../core/event.models';
import { countDevices } from '../devices/device-counts';

export type Period = '24h' | '7d';
const HOUR = 3_600_000;

export function timeWindow(period: Period, end: number) {
  const size = period === '24h' ? 2 * HOUR : 24 * HOUR;
  const count = period === '24h' ? 12 : 7;
  return { start: end - size * count, end, size, count, period };
}

export type TimeWindow = ReturnType<typeof timeWindow>;

export function inventory(devices: Device[], at: number) {
  const counts = countDevices(devices, at);
  let offset = 0;
  const trust = TRUST_LEVELS.map((level) => {
    const value = devices.filter((device) => device.trust_level === level).length;
    const percent = counts.total ? (100 * value) / counts.total : 0;
    const entry = { level, value, percent, offset };
    offset += percent;
    return entry;
  });
  return { counts, trust, at };
}

/** The API sorts by cursor, not occurrence time. Sort copies for the chart
 * and keep the page limit visible even if every displayed bucket is filled. */
export function activity(page: EventPage, window: TimeWindow) {
  const { start, end, count, size } = window;
  const buckets = Array.from({ length: count }, (_, i) => ({
    start: start + i * size,
    end: start + (i + 1) * size,
    events: [] as TimelineEvent[],
    info: 0,
    warning: 0,
    critical: 0,
  }));
  const events = [...page.items].sort(
    (a, b) => Date.parse(b.occurred_at) - Date.parse(a.occurred_at),
  );
  const totals = { info: 0, warning: 0, critical: 0 };
  for (const event of events) {
    const time = Date.parse(event.occurred_at);
    if (
      !Number.isFinite(time) ||
      time < start ||
      time > end ||
      !Object.hasOwn(totals, event.severity)
    ) {
      throw new Error('Invalid event in the requested interval');
    }
    // Both query bounds are inclusive. An internal boundary opens the next bin.
    const bucket = buckets[Math.min(count - 1, Math.floor((time - start) / size))];
    bucket.events.push(event);
    bucket[event.severity]++;
    totals[event.severity]++;
  }
  const peak = Math.max(...buckets.map((bucket) => bucket.events.length));
  const ceiling = Math.max(2, 2 * Math.ceil(peak / 2));
  return {
    window,
    events,
    buckets,
    totals,
    ceiling,
    partial: page.next_before !== null || page.truncated,
  };
}

export type Activity = ReturnType<typeof activity>;
export type Inventory = ReturnType<typeof inventory>;

/** Only counts and timestamps go to the file, never event payloads or device attributes. */
export function report(data: Activity, devices: Inventory, synthetic: boolean): string {
  const { counts } = devices;
  const { totals, events, window } = data;
  return [
    '# Argowei network summary',
    '',
    synthetic ? '**Synthetic demo data.**' : 'Source: Argowei API.',
    '',
    '## Recorded inventory',
    '',
    'Retrieved at ' + new Date(devices.at).toISOString(),
    '',
    '- Devices: ' + counts.total,
    '- Online: ' + counts.online,
    '- Offline: ' + counts.offline,
    '- Unknown or suspicious: ' + counts.needsReview,
    '',
    '## Timeline',
    '',
    new Date(window.start).toISOString() +
      ' to ' +
      new Date(window.end).toISOString() +
      ' (inclusive)',
    '',
    ...(data.partial
      ? ['**Partial results. More events exist than fit on the first page.**', '']
      : []),
    events.length ? 'Events returned: ' + events.length : 'No events recorded in this window.',
    '',
    '| Interval start (UTC) | Info | Warning | Critical |',
    '| --- | ---: | ---: | ---: |',
    ...data.buckets.map(
      (b) => `| ${new Date(b.start).toISOString()} | ${b.info} | ${b.warning} | ${b.critical} |`,
    ),
    `| Total | ${totals.info} | ${totals.warning} | ${totals.critical} |`,
    '',
    'Counts describe recorded events. A zero count cannot establish continuous monitoring.',
    '',
  ].join('\n');
}
