import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { DeviceRisk } from '../../core/risk.models';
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
