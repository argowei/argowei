import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { DeviceRisk, SavedAssessment } from '../../core/risk.models';
import { providePageTesting } from '../../testing';
import { DeviceRiskPanel } from './device-risk-panel';

const snapshot: DeviceRisk = {
  device_id: 7,
  evaluated_at: '2026-02-02T12:00:00Z',
  trust_level: 'trusted',
  score: 0,
  contributions: [
    { signal: 'new_open_port', points: 20 },
    { signal: 'manually_trusted', points: -20 },
  ],
  gaps: ['local_address', 'uncompared_ports'],
  scans: [
    { id: 8, started_at: '2026-02-01T12:00:00Z', finished_at: '2026-02-01T12:00:05Z' },
    { id: 6, started_at: '2026-01-31T12:00:00Z', finished_at: '2026-01-31T12:00:02Z' },
  ],
  ports: { state: 'compared', opened: 2, uncompared: 1 },
  unavailable_reason: null,
  ports_expire_at: '2026-02-02T12:00:05Z',
};

const saved: SavedAssessment = {
  id: 21,
  schema_version: 1,
  reason: 'scan_completed',
  review: {
    ...snapshot,
    weights: { unknown_device: 15, unknown_vendor: 0, new_open_port: 42, trusted_discount: 12 },
    contributions: [
      { signal: 'new_open_port', points: 42 },
      { signal: 'manually_trusted', points: -12 },
    ],
    score: 30,
  },
};

describe('DeviceRiskPanel', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: providePageTesting() });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    vi.useRealTimers();
    http.verify();
  });

  function render() {
    const fixture = TestBed.createComponent(DeviceRiskPanel);
    fixture.componentRef.setInput('deviceId', 7);
    fixture.detectChanges();
    const el: HTMLElement = fixture.nativeElement;
    const load = () => http.expectOne({ method: 'GET', url: '/api/devices/7/risk' });
    return { fixture, el, load, button: el.querySelector('button')! };
  }

  function withHistory() {
    const view = render();
    const { fixture, el, load } = view;
    load().flush(snapshot);
    fixture.detectChanges();
    const path = '/api/devices/7/risk/history';
    http.expectNone(path);
    const toggle = el.querySelector<HTMLButtonElement>('app-risk-history .toggle')!;
    toggle.click();
    fixture.detectChanges();
    const request = http.expectOne({ method: 'GET', url: path });
    const history = el.querySelector<HTMLElement>('#risk-history')!;
    return { ...view, toggle, request, history, path };
  }

  it('distinguishes the first discovery from a port scan and preserves the observation time', () => {
    const { fixture, request, history } = withHistory();
    const first: SavedAssessment = {
      id: 20,
      schema_version: 1,
      reason: 'device_discovered',
      review: {
        ...saved.review,
        discovery: { scan_id: 18, observed_at: '2026-02-02T11:59:49Z' },
        trust_level: 'unknown',
        score: 15,
        contributions: [{ signal: 'unknown_device', points: 15 }],
        gaps: ['local_address', 'no_scan_comparison'],
        scans: [],
        ports: { state: 'unavailable' },
        unavailable_reason: 'insufficient_history',
        ports_expire_at: null,
      },
    };
    request.flush({ limit: 50, items: [saved, first] });
    fixture.detectChanges();
    const rows = history.querySelectorAll<HTMLButtonElement>('.entry');
    expect(rows[1].textContent).toContain('First discovery');
    rows[1].click();
    fixture.detectChanges();
    expect(history.textContent).toContain('Discovery scan #18');
    expect(history.textContent).toContain('2 Feb 2026, 11:59:49 UTC');
    expect(history.textContent).toContain('Evaluated 2 Feb 2026, 12:00:00 UTC');
    expect(history.textContent).toContain('needs two completed scans');
    expect(history.textContent).not.toContain('Completed scans');
    rows[0].click();
    fixture.detectChanges();
    expect(history.textContent).not.toContain('Discovery scan');
    expect(history.textContent).toContain('Latest #8');
  });

  it('keeps unfamiliar reasons readable alongside known entries of the same format', () => {
    const { fixture, request, history } = withHistory();
    request.flush({
      limit: 50,
      items: [
        { ...saved, id: 102, reason: 'future_reason' },
        saved,
        { ...saved, id: 100, reason: 'constructor' },
      ],
    });
    fixture.detectChanges();
    expect(Array.from(history.querySelectorAll('.reason'), (el) => el.textContent)).toEqual([
      'Other event',
      'Scan completed',
      'Other event',
    ]);
    history.querySelector<HTMLButtonElement>('.entry')!.click();
    fixture.detectChanges();
    expect(history.querySelector('.score strong')?.textContent).toBe('30');
    expect(history.textContent).not.toContain('future_reason');
  });

  it.each([null, ' ', 5])('rejects a malformed assessment reason %j', (reason) => {
    const { fixture, request, history } = withHistory();
    request.flush({ limit: 50, items: [{ ...saved, reason }] });
    fixture.detectChanges();
    expect(history.textContent).toContain('cannot display');
    expect(history.querySelector('.entry')).toBeNull();
  });

  it('keeps the original assessment visible when the current evidence expires', () => {
    vi.useFakeTimers();
    const { fixture, el, request, history } = withHistory();
    request.flush({ limit: 50, items: [saved] });
    fixture.detectChanges();
    const entry = history.querySelector<HTMLButtonElement>('.entry')!;
    expect(entry.textContent).toContain('Scan completed');
    entry.click();
    fixture.detectChanges();
    expect(entry.getAttribute('aria-expanded')).toBe('true');
    expect(el.querySelector('.score strong')?.textContent).toBe('0');
    expect(history.querySelector('.score strong')?.textContent).toBe('30');
    expect(history.querySelector('details')?.open).toBe(true);
    expect(Array.from(history.querySelectorAll('details dd'), (cell) => cell.textContent)).toEqual([
      '+15',
      'Off',
      '+42',
      '-12',
    ]);
    expect(history.querySelector('.signals')?.textContent).toContain('+42');
    expect(history.textContent).toContain('prior state: 1');
    expect(history.textContent).toContain('Previous #6');
    expect(history.textContent).toContain('Evidence cutoff');
    vi.advanceTimersByTime(6000);
    fixture.detectChanges();
    expect(el.textContent).toContain('evidence has expired');
    expect(el.querySelectorAll('.score')).toHaveLength(1);
    expect(history.textContent).toContain('Score at the time');
  });

  it('pages locally, keeps keyboard focus and replaces open history on refresh', () => {
    const { fixture, request, history, load, button, path } = withHistory();
    const items = Array.from({ length: 6 }, (_, i) => ({
      ...saved,
      id: 10 - i,
      reason: i === 5 ? 'trust_changed' : 'scan_completed',
    }));
    request.flush({ limit: 50, items });
    fixture.detectChanges();
    const [newer, older] = Array.from(history.querySelectorAll<HTMLButtonElement>('.pager button'));
    expect(history.querySelectorAll('.entry')).toHaveLength(5);
    history.querySelector<HTMLButtonElement>('.entry')!.click();
    fixture.detectChanges();
    older.focus();
    older.click();
    fixture.detectChanges();
    expect(document.activeElement).toBe(older);
    expect(older.getAttribute('aria-disabled')).toBe('true');
    expect(history.querySelector('.assessment')).toBeNull();
    expect(history.querySelectorAll('.entry')).toHaveLength(1);
    expect(history.textContent).toContain('Trust changed');
    newer.click();
    fixture.detectChanges();
    expect(history.textContent).not.toContain('Trust changed');
    http.expectNone(path);
    button.click();
    fixture.detectChanges();
    expect(history.querySelector('.entry')).toBeNull();
    load().flush({}, { status: 503, statusText: 'Unavailable' });
    http.expectOne(path).flush({ limit: 50, items: [] });
    fixture.detectChanges();
    expect(history.textContent).toContain('No assessments saved');
  });

  it('cancels a pending history read on collapse and when switching devices', () => {
    const { fixture, toggle, request, history, path } = withHistory();
    toggle.click();
    fixture.detectChanges();
    expect(request.cancelled).toBe(true);
    toggle.click();
    fixture.detectChanges();
    const pending = http.expectOne(path);
    fixture.componentRef.setInput('deviceId', 9);
    fixture.detectChanges();
    expect(pending.cancelled).toBe(true);
    http.expectOne('/api/devices/9/risk').flush({ ...snapshot, device_id: 9 });
    http.expectOne('/api/devices/9/risk/history').flush({ limit: 50, items: [saved] });
    fixture.detectChanges();
    expect(history.textContent).toContain('different device');
    expect(history.querySelector('.entry')).toBeNull();
  });

  it('isolates unavailable and unsupported histories from the current assessment', () => {
    const { fixture, el, toggle, request, history, path } = withHistory();
    request.flush({}, { status: 404, statusText: 'Not Found' });
    fixture.detectChanges();
    expect(history.textContent).toContain('history is unavailable');
    for (let i = 0; i < 2; i++) {
      toggle.click();
      fixture.detectChanges();
    }
    http.expectOne(path).flush({ limit: 50, items: [{ ...saved, schema_version: 2 }] });
    fixture.detectChanges();
    expect(history.textContent).toContain('cannot display');
    expect(history.querySelector('.entry')).toBeNull();
    expect(el.querySelector('.score strong')?.textContent).toBe('0');
  });

  it('explains a zero total, including both signed signals, scan references and gaps', () => {
    const { fixture, el, load } = render();
    load().flush(snapshot);
    fixture.detectChanges();
    expect(el.querySelector('.score strong')?.textContent).toBe('0');
    expect(el.querySelector('.signals')?.textContent).toContain('+20');
    expect(el.querySelector('.signals')?.textContent).toContain('-20');
    expect(el.textContent).toContain('private MAC');
    expect(el.textContent).toContain('prior state: 1');
    expect(el.textContent).toContain('Confirmed openings: 2');
    expect(el.textContent).toContain('Latest #8');
    expect(el.textContent).toContain('Previous #6');
    expect(el.textContent).toContain('2 Feb 2026, 12:00:05 UTC');
    expect(el.querySelector('details')).toBeNull();
  });

  it('distinguishes configured weights from contributions and drops old settings on refresh', () => {
    const { fixture, el, load, button } = render();
    load().flush({
      ...snapshot,
      weights: { unknown_device: 90, unknown_vendor: 0, new_open_port: 120, trusted_discount: 45 },
      contributions: [
        { signal: 'new_open_port', points: 120 },
        { signal: 'manually_trusted', points: -45 },
      ],
      score: 75,
    } satisfies DeviceRisk);
    fixture.detectChanges();
    expect(el.querySelector('.score strong')?.textContent).toBe('75');
    expect(el.querySelector('summary')?.textContent).toContain('1 disabled');
    el.querySelector('summary')!.click();
    expect(Array.from(el.querySelectorAll('details dd'), (cell) => cell.textContent)).toEqual([
      '+90',
      'Off',
      '+120',
      '-45',
    ]);
    expect(el.querySelector('.signals')!.textContent).not.toContain('+90');
    button.click();
    fixture.detectChanges();
    load().flush(snapshot);
    fixture.detectChanges();
    expect(el.querySelector('details')).toBeNull();
    expect(el.querySelector('.score strong')?.textContent).toBe('0');
  });

  it('withdraws expired evidence on the server interval, including time in flight', () => {
    vi.useFakeTimers();
    const { fixture, el, load } = render();
    vi.advanceTimersByTime(2000);
    load().flush(snapshot);
    fixture.detectChanges();
    expect(el.querySelector('.score')).not.toBeNull();
    vi.advanceTimersByTime(3000);
    fixture.detectChanges();
    expect(el.querySelector('.score')).toBeNull();
    expect(el.textContent).toContain('evidence has expired');
  });

  it.each(['pageshow', 'focus', 'visibilitychange'])(
    'checks elapsed wall time on %s even if the expiry timer was suspended',
    (event) => {
      vi.useFakeTimers();
      const { fixture, el, load } = render();
      vi.advanceTimersByTime(2000);
      load().flush(snapshot);
      fixture.detectChanges();
      expect(el.querySelector('.score')).not.toBeNull();
      vi.setSystemTime(Date.now() + 3001);
      const target = event === 'visibilitychange' ? document : window;
      target.dispatchEvent(new Event(event));
      fixture.detectChanges();
      expect(el.querySelector('.score')).toBeNull();
      expect(el.textContent).toContain('evidence has expired');
    },
  );

  it('keeps focus on refresh, clears a failed read and shows why a comparison is missing', () => {
    vi.useFakeTimers();
    const { fixture, el, load, button } = render();
    load().flush(snapshot);
    fixture.detectChanges();
    button.focus();
    button.click();
    fixture.detectChanges();
    expect(el.querySelector('.score')).toBeNull();
    load().flush({}, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')?.textContent).toContain('unavailable');
    expect(document.activeElement).toBe(button);
    button.click();
    fixture.detectChanges();
    load().flush({
      ...snapshot,
      trust_level: 'suspicious',
      contributions: [],
      gaps: ['no_vendor_lookup', 'no_scan_comparison'],
      ports: { state: 'unavailable' },
      unavailable_reason: 'unverified_address',
      ports_expire_at: null,
    } satisfies DeviceRisk);
    vi.advanceTimersByTime(6000);
    fixture.detectChanges();
    expect(el.textContent).toContain('suspicious');
    expect(el.textContent).toContain('No rules contributed points');
    expect(el.textContent).toContain('No valid MAC');
    expect(el.textContent).toContain('address could not be tied');
    expect(el.textContent).not.toContain('Confirmed openings');
    expect(el.querySelector('[role=alert]')).toBeNull();
  });

  it('drops a pending read when switching devices and never shows a mismatched reply', () => {
    const { fixture, el, load } = render();
    const first = load();
    fixture.componentRef.setInput('deviceId', 9);
    fixture.detectChanges();
    expect(first.cancelled).toBe(true);
    http.expectOne('/api/devices/9/risk').flush(snapshot);
    fixture.detectChanges();
    expect(el.querySelector('.score')).toBeNull();
    expect(el.textContent).toContain('different device');
  });
});
