import { EventPage, TimelineEvent } from '../../core/event.models';
import { device } from '../../testing';
import { activity, inventory, report, timeWindow } from './activity';

const end = Date.parse('2026-03-30T12:00:00Z');
const day = timeWindow('24h', end);
const week = timeWindow('7d', end);
const page: EventPage = { items: [], next_before: null, truncated: false };

function at(timestamp: number, severity: TimelineEvent['severity'] = 'info'): TimelineEvent {
  return {
    id: timestamp,
    cursor: String(timestamp),
    occurred_at: new Date(timestamp).toISOString(),
    type: 'device.online',
    schema_version: 1,
    severity,
    device: null,
    payload: { ip: '192.0.2.1', name: 'private payload' },
  };
}

describe('overview activity', () => {
  it('counts shared boundaries once, includes both API endpoints and orders by occurrence', () => {
    const items = [at(day.start), at(end, 'critical'), at(day.start + day.size, 'warning')];
    const result = activity({ ...page, items }, day);
    expect(result.buckets.map((b) => b.events.length)).toEqual([
      1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]);
    expect(result.events).toEqual([items[1], items[2], items[0]]);
    expect(result.totals).toEqual({ info: 1, warning: 1, critical: 1 });
    expect(result.partial).toBe(false);
  });

  it('uses elapsed hours across daylight saving changes and rejects out-of-window records', () => {
    expect(week.end - week.start).toBe(168 * 3600000);
    expect(week.count).toBe(7);
    for (const time of [week.start - 1, week.end + 1]) {
      expect(() => activity({ ...page, items: [at(time)] }, week)).toThrow();
    }
  });

  it('keeps unknown and suspicious separate in the distribution and together for review', () => {
    const data = inventory(
      [device({ trust_level: 'unknown' }), device({ trust_level: 'suspicious' })],
      end,
    );
    expect(data.trust.map((t) => t.percent)).toEqual([0, 0, 0, 50, 50]);
    expect(data.counts.needsReview).toBe(2);
    expect(inventory([], end).trust.every((t) => t.percent === 0)).toBe(true);
  });

  it('marks a partial page and omits payloads and device identifiers from Markdown', () => {
    const data = activity({ ...page, items: [at(end)], next_before: 'next' }, day);
    const devices = inventory(
      [device({ label: 'private label', notes: 'private note', mac_address: '02:01:02:03:04:05' })],
      end,
    );
    const text = report(data, devices, true);
    expect(text).toContain('Synthetic demo data');
    expect(text).toContain('Partial results');
    expect(text).toContain('| Total | 1 | 0 | 0 |');
    expect(text).not.toMatch(/02:01:02|private|192\.0\.2/);
    expect(activity({ ...page, truncated: true }, week).partial).toBe(true);
  });

  it('exports an empty week deterministically with the scope and missing coverage caveat', () => {
    expect(report(activity(page, week), inventory([], end), false)).toMatchInlineSnapshot(`
      "# Argowei network summary

      Source: Argowei API.

      ## Recorded inventory

      Retrieved at 2026-03-30T12:00:00.000Z

      - Devices: 0
      - Online: 0
      - Offline: 0
      - Unknown or suspicious: 0

      ## Timeline

      2026-03-23T12:00:00.000Z to 2026-03-30T12:00:00.000Z (inclusive)

      No events recorded in this window.

      | Interval start (UTC) | Info | Warning | Critical |
      | --- | ---: | ---: | ---: |
      | 2026-03-23T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-24T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-25T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-26T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-27T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-28T12:00:00.000Z | 0 | 0 | 0 |
      | 2026-03-29T12:00:00.000Z | 0 | 0 | 0 |
      | Total | 0 | 0 | 0 |

      Counts describe recorded events. A zero count cannot establish continuous monitoring.
      "
    `);
  });
});
