import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { device, providePageTesting, sleep } from '../../testing';
import { Overview } from './overview';

describe('Network overview', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({ providers: providePageTesting() });
  });
  afterEach(() => TestBed.inject(HttpTestingController).verify());

  async function render() {
    const fixture = TestBed.createComponent(Overview);
    const http = TestBed.inject(HttpTestingController);
    const el: HTMLElement = fixture.nativeElement;
    fixture.detectChanges();
    await sleep();
    function load(hours: number) {
      http.expectOne('/api/devices').flush([device({ trust_level: 'suspicious' })]);
      http.expectOne('/api/discovery/status').flush([]);
      const events = http.expectOne((req) => req.url === '/api/events');
      const params = events.request.params;
      expect(params.get('limit')).toBe('200');
      const to = params.get('to')!;
      expect(Date.parse(to) - Date.parse(params.get('from')!)).toBe(hours * 3600000);
      return { events, to };
    }
    return { el, fixture, http, load };
  }

  it('pins a bar until resumed, then requests a new window when the period changes', async () => {
    const { el, fixture, http, load } = await render();
    const { events, to } = load(24);
    events.flush({
      items: [
        {
          id: 1,
          cursor: '1',
          occurred_at: to,
          severity: 'warning',
          type: 'device.offline',
          device: null,
          payload: {},
          schema_version: 1,
        },
      ],
      next_before: 'older',
      truncated: false,
    });
    fixture.detectChanges();
    expect(el.textContent).toContain('Partial results');
    expect(el.querySelector('.metrics a:nth-child(3)')?.getAttribute('href')).toBe(
      '/devices?trust=review',
    );
    const intervals = el.querySelectorAll<HTMLButtonElement>('.interval');
    expect(intervals).toHaveLength(12);
    intervals[11].click();
    fixture.detectChanges();
    expect(el.textContent).toContain('Selected interval');
    expect(el.textContent).toContain('Marked offline');
    document.dispatchEvent(new Event('visibilitychange'));
    http.expectNone((req) => req.url === '/api/events');
    el.querySelector<HTMLButtonElement>('.range button:last-child')!.click();
    load(168).events.flush({ items: [], next_before: null, truncated: false });
    fixture.detectChanges();
    expect(el.textContent).toContain('No events recorded');
    expect(el.textContent).not.toContain('Selected interval');
    expect(el.querySelector<HTMLButtonElement>('.export-report')!.disabled).toBe(false);
  });

  it('keeps available panels usable without turning an unavailable feed into zero events', async () => {
    const { el, fixture, load } = await render();
    load(24).events.flush({}, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Could not load timeline');
    expect(el.textContent).not.toContain('No events recorded');
    expect(el.querySelector('.metrics strong')?.textContent).toBe('1');
    expect(el.querySelector<HTMLButtonElement>('.export-report')!.disabled).toBe(true);
  });
});
