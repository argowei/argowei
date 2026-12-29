import { HttpTestingController } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { AuthService } from '../../core/auth.service';
import { device, providePageTesting, sleep } from '../../testing';
import { Overview } from './overview';
import { ReviewStore } from './review-store';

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

  it('keeps the review independent of the chart, latest list and alert state', async () => {
    TestBed.inject(AuthService).session.set({ kind: 'authenticated', username: 'overview' });
    const store = TestBed.inject(ReviewStore);
    const prior = { cursor: 'old', at: '2026-03-11T12:00:00Z' };
    store.write(prior);
    const { el, fixture, http, load } = await render();
    const { events, to } = load(24);
    const change = {
      id: 2,
      cursor: 'new',
      occurred_at: to,
      severity: 'warning',
      type: 'port.opened',
      device: { id: 5, display_name: 'Server' },
      payload: { port: 80, protocol: 'tcp', scan_id: 3 },
      schema_version: 1,
    };
    const page = { items: [change], next_before: null, truncated: false };
    events.flush(page);
    fixture.detectChanges();
    const click = (selector: string) => {
      el.querySelector<HTMLButtonElement>(selector)!.click();
      fixture.detectChanges();
    };
    const text = () => el.querySelector('.changes')!.textContent;
    expect(text()).toContain('Port 80/tcp opened');
    http.expectNone((req) => req.url === '/api/events');
    click('.switcher');
    click('.menu button:last-child');
    http.expectOne('/api/events?limit=200&after=old').flush(page);
    fixture.detectChanges();
    expect(text()).toContain('changed from closed to open');
    expect(text()).toContain('1 device');
    expect(el.querySelector('.changes li a')?.getAttribute('href')).toBe('/devices/5');
    click('.review-actions button');
    http.expectOne('/api/events?limit=200&after=new').flush({ ...page, items: [] });
    fixture.detectChanges();
    expect(text()).toContain('No new changes since your review.');
    expect(text()).toContain('Undo review');
    click('.review-actions button');
    http.expectOne('/api/events?limit=200&after=old').flush({ ...page, truncated: true });
    fixture.detectChanges();
    expect(store.read()).toEqual(prior);
    expect(text()).toContain('Load older changes');
    click('.interval:last-of-type');
    expect(text()).toContain('Selected interval');
    expect(el.querySelector('.review-actions')).toBeNull();
    click('.changes .secondary');
    // The rolling chart is still loading. Its previous review page is gone.
    expect(text()).not.toContain('Load older changes');
    load(24).events.flush(page);
    fixture.detectChanges();
    http.expectOne('/api/events?limit=200&after=old').flush(page);
    fixture.detectChanges();
    expect(text()).toContain('Mark as reviewed');
    click('.switcher');
    click('.menu button:first-child');
    expect(text()).toContain('Port 80/tcp opened');
    expect(el.querySelector('.review-actions')).toBeNull();
    store.write(null);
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
