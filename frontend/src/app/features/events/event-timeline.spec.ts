import { HttpTestingController, TestRequest } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { EventPage, TimelineEvent } from '../../core/event.models';
import { EVENT_POLL_MS } from '../../core/events.service';
import { device, providePageTesting, sleep } from '../../testing';
import { EventTimeline } from './event-timeline';

let nextId = 100;

function event(overrides: Partial<TimelineEvent> = {}): TimelineEvent {
  const id = overrides.id ?? nextId--;
  return {
    id,
    cursor: `c${id}`,
    occurred_at: new Date(Date.now() - 60_000).toISOString(),
    type: 'device.discovered',
    schema_version: 1,
    severity: 'info',
    device: {
      id: 3,
      display_name: 'printer',
      mac_address: '00:80:77:aa:bb:01',
      vendor: null,
    },
    payload: { ip: '192.168.1.20', interface: 'eth0', baseline: false },
    ...overrides,
  };
}

const page = (
  items: TimelineEvent[],
  next_before: string | null = null,
  truncated = false,
): EventPage => ({
  items,
  next_before,
  truncated,
});

describe('EventTimeline', () => {
  let http: HttpTestingController;

  function setup(pollMs = 0): void {
    TestBed.configureTestingModule({
      providers: [...providePageTesting(), { provide: EVENT_POLL_MS, useValue: pollMs }],
    });
    http = TestBed.inject(HttpTestingController);
  }

  afterEach(() => {
    http.verify();
    vi.useRealTimers();
  });

  /** Lets effects run; advances fake timers when a test uses them. */
  const settle = () => (vi.isFakeTimers() ? vi.advanceTimersByTimeAsync(5) : sleep());

  const listRequest = (check: (params: URLSearchParams) => boolean = () => true): TestRequest =>
    http.expectOne(
      (r) => r.url === '/api/events' && check(new URLSearchParams(r.params.toString())),
    );

  const unavailable = (request: TestRequest) =>
    request.flush({}, { status: 503, statusText: 'Unavailable' });

  function severity(el: HTMLElement, value: string): void {
    const select = el.querySelector<HTMLSelectElement>('#ev-severity')!;
    select.value = value;
    select.dispatchEvent(new Event('change'));
  }

  async function render(
    first: EventPage,
  ): Promise<{ fixture: ComponentFixture<EventTimeline>; el: HTMLElement }> {
    const fixture = TestBed.createComponent(EventTimeline);
    fixture.detectChanges();
    await settle();
    http.expectOne('/api/devices').flush([]);
    http
      .expectOne('/api/events/types')
      .flush([{ type: 'device.discovered', schema_version: 1, severity: 'info' }]);
    listRequest().flush(first);
    fixture.detectChanges();
    return { fixture, el: fixture.nativeElement as HTMLElement };
  }

  it('shows events newest first with their device and a description', async () => {
    setup();
    const { el } = await render(
      page([
        event({ id: 2 }),
        event({ id: 1, type: 'device.offline', payload: { missed_scans: 3 } }),
      ]),
    );

    const rows = [...el.querySelectorAll('li.event')].map((li) =>
      li.textContent?.replace(/\s+/g, ' ').trim(),
    );
    expect(rows[0]).toContain('Discovered');
    expect(rows[0]).toContain('printer: First seen at 192.168.1.20 on eth0.');
    expect(rows[1]).toContain('Marked offline after 3 missed scans.');
    expect(el.querySelector('li.event a')?.getAttribute('href')).toBe('/devices/3');
    expect(el.querySelector('button.more')).toBeNull();
  });

  const offline = (payload: Record<string, unknown> = {}) =>
    event({
      type: 'device.offline',
      occurred_at: '2026-01-01T10:01:30.123Z',
      payload: {
        interface: 'lab-wifi',
        last_seen: '2026-01-01T10:00:00.123Z',
        missed_scans: 4,
        silent_for_secs: 90,
        policy: { offline_after_missed_scans: 4, offline_after_secs: 90 },
        ...payload,
      },
    });

  it('compares recorded evidence with both historical minimums and keeps it open on poll', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([offline()]));
    const details = el.querySelector('details')!;
    expect(details.open).toBe(false);
    details.open = true;
    details.dispatchEvent(new Event('toggle'));
    fixture.detectChanges();
    const cells = [...details.querySelectorAll('td')].map((cell) => cell.textContent.trim());
    expect(cells).toEqual(['4', '4', '1 min 30 s', '1 min 30 s']);
    expect(details.textContent).toContain('lab-wifi');
    expect(details.querySelector('time')?.dateTime).toBe('2026-01-01T10:00:00.123Z');
    expect(details.textContent).toContain('Both minimums were met');
    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.has('after')).flush(page([event()]));
    fixture.detectChanges();
    expect(el.querySelector('details')).toBe(details);
    expect(details.open).toBe(true);
    fixture.destroy();
  });

  it('distinguishes a missing policy, a zero time minimum and contradictory evidence', async () => {
    setup();
    const { fixture, el } = await render(
      page([
        offline({ policy: null, last_seen: 'not a timestamp' }),
        offline({ policy: { offline_after_missed_scans: 1, offline_after_secs: 0 } }),
        offline({ silent_for_secs: 89 }),
        offline({ missed_scans: 3 }),
        offline({ missed_scans: 3, silent_for_secs: null }),
        offline({ missed_scans: null, silent_for_secs: 89 }),
        { ...offline(), schema_version: 2 },
        event(),
      ]),
    );
    const panels = [...el.querySelectorAll('details')];
    expect(panels).toHaveLength(6);
    for (const panel of panels) {
      panel.open = true;
      panel.dispatchEvent(new Event('toggle'));
    }
    fixture.detectChanges();
    expect(panels[0].textContent).toContain('Unavailable');
    expect(panels[0].querySelector('td:last-child')?.textContent.trim()).toBe('No data');
    expect(panels[0].textContent).not.toContain('not a timestamp');
    expect(panels[0].textContent).not.toContain('Both minimums were met');
    expect(panels[1].querySelector('tr:last-child td:last-child')?.textContent.trim()).toBe('0 s');
    expect(panels[1].textContent).toContain('Both minimums were met');
    for (const panel of panels.slice(2)) expect(panel.textContent).toContain('below');
  });

  it('starts filtered to the device from the URL and sends filters to the API', async () => {
    setup();
    const fixture = TestBed.createComponent(EventTimeline);
    fixture.componentRef.setInput('device', '3');
    fixture.detectChanges();
    await settle();
    http.expectOne('/api/devices').flush([device({ id: 3, label: 'Printer' })]);
    http.expectOne('/api/events/types').flush([]);
    listRequest((p) => p.get('device') === '3').flush(page([event()]));
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    severity(el, 'warning');
    listRequest((p) => p.get('device') === '3' && p.get('severity') === 'warning').flush(page([]));
    fixture.detectChanges();

    expect(el.textContent).toContain('No event matches these filters.');
    (el.querySelector('.state button') as HTMLButtonElement).click();
    listRequest((p) => !p.has('device') && !p.has('severity')).flush(page([]));
  });

  it('discards the previous rows and both cursors when a new filter fails', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([event({ id: 9 })], 'c9'));
    severity(el, 'warning');
    unavailable(listRequest((p) => p.get('severity') === 'warning'));
    fixture.detectChanges();

    expect(el.querySelector('li.event')).toBeNull();
    expect(el.querySelector('button.more')).toBeNull();
    expect(el.querySelector('.state button')?.textContent).toContain('Retry');
    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.toString() === 'severity=warning').flush(
      page([event({ id: 5, severity: 'warning' })], 'c5'),
    );
    fixture.detectChanges();
    expect(el.querySelectorAll('li.event')).toHaveLength(1);
    expect(el.querySelector('.sev-warning')).not.toBeNull();
    expect(el.querySelector('[role=alert]')).toBeNull();
    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.get('after') === 'c5').flush(page([]));
    fixture.destroy();
  });

  it('cancels superseded paging, polling and first-page requests', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([event({ id: 9 })], 'c9'));
    el.querySelector<HTMLButtonElement>('.more')!.click();
    const older = listRequest((p) => p.get('before') === 'c9');
    severity(el, 'warning');
    const warnings = listRequest((p) => p.get('severity') === 'warning');
    expect(older.cancelled).toBe(true);
    severity(el, 'critical');
    listRequest((p) => p.get('severity') === 'critical').flush(page([]));
    expect(warnings.cancelled).toBe(true);
    await vi.advanceTimersByTimeAsync(1000);
    const polling = listRequest((p) => p.get('severity') === 'critical');
    severity(el, '');
    const current = listRequest((p) => !p.has('severity'));
    expect(polling.cancelled).toBe(true);
    expect(current.cancelled).toBe(false);
    fixture.destroy();
    expect(current.cancelled).toBe(true);
  });

  it('keeps an older-page failure visible through a successful poll until retry', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([event({ id: 9 })], 'c9'));
    const more = el.querySelector<HTMLButtonElement>('.more')!;
    more.click();
    unavailable(listRequest((p) => p.get('before') === 'c9'));
    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.get('after') === 'c9').flush(page([event({ id: 10 })]));
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')?.textContent).toContain('Could not load older events');
    more.click();
    listRequest((p) => p.get('before') === 'c9').flush(page([event({ id: 8 })]));
    fixture.detectChanges();
    expect(el.querySelectorAll('li.event')).toHaveLength(3);
    expect(el.querySelector('[role=alert]')).toBeNull();
    fixture.destroy();
  });

  it('keeps a device from the URL visible when the device list is unavailable', async () => {
    setup();
    const fixture = TestBed.createComponent(EventTimeline);
    fixture.componentRef.setInput('device', '42');
    fixture.detectChanges();
    await settle();
    unavailable(http.expectOne('/api/devices'));
    http.expectOne('/api/events/types').flush([]);
    listRequest((p) => p.get('device') === '42').flush(page([]));
    fixture.detectChanges();
    const select = (fixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>(
      '#ev-device',
    )!;
    expect(select.value).toBe('42');
    expect(select.selectedOptions[0].textContent).toContain('42');
  });

  it('lets a slow poll finish and releases a stalled request for recovery', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([event({ id: 9 })]));
    await vi.advanceTimersByTimeAsync(1000);
    const slow = listRequest((p) => p.get('after') === 'c9');
    await vi.advanceTimersByTimeAsync(1000);
    expect(slow.cancelled).toBe(false);
    slow.flush(page([event({ id: 10 })]));
    await vi.advanceTimersByTimeAsync(1000);
    const stalled = listRequest((p) => p.get('after') === 'c10');
    await vi.advanceTimersByTimeAsync(15_000);
    fixture.detectChanges();
    expect(stalled.cancelled).toBe(true);
    expect(el.querySelector('[role=alert]')?.textContent).toContain('timed out');
    expect(el.querySelectorAll('li.event')).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.get('after') === 'c10').flush(page([]));
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')).toBeNull();
    fixture.destroy();
  });

  it('turns local datetime filters into UTC timestamps', async () => {
    setup();
    const { fixture, el } = await render(page([]));
    const from = el.querySelector<HTMLInputElement>('#ev-from')!;
    from.value = '2026-01-01T12:00';
    from.dispatchEvent(new Event('change'));
    listRequest((p) => p.get('from') === new Date('2026-01-01T12:00').toISOString()).flush(
      page([]),
    );
    fixture.detectChanges();
  });

  it('loads older pages and appends them', async () => {
    setup();
    const { fixture, el } = await render(page([event({ id: 9 })], 'c9'));

    (el.querySelector('button.more') as HTMLButtonElement).click();
    listRequest((p) => p.get('before') === 'c9').flush(page([event({ id: 8 })]));
    fixture.detectChanges();

    expect(el.querySelectorAll('li.event').length).toBe(2);
    expect(el.querySelector('button.more')).toBeNull();
  });

  it('adds new events on top while the page is open', async () => {
    vi.useFakeTimers();
    setup(1000);
    const { fixture, el } = await render(page([event({ id: 9 })]));

    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.get('after') === 'c9').flush(page([event({ id: 11 }), event({ id: 10 })]));
    fixture.detectChanges();
    expect(el.querySelectorAll('li.event').length).toBe(3);

    await vi.advanceTimersByTimeAsync(1000);
    listRequest((p) => p.get('after') === 'c11').flush(page([event({ id: 12 })], null, true));
    fixture.detectChanges();
    expect(el.querySelector('.banner.info')?.textContent).toContain('More new events arrived');
    expect(el.querySelectorAll('li.event').length).toBe(3);

    el.querySelector<HTMLButtonElement>('.banner.info button')!.click();
    unavailable(listRequest((p) => !p.has('after')));
    fixture.detectChanges();
    expect(el.querySelectorAll('li.event')).toHaveLength(3);
    expect(el.querySelector('.banner.info')).not.toBeNull();
    await vi.advanceTimersByTimeAsync(1000);
    http.expectNone((r) => r.url === '/api/events');
    el.querySelector<HTMLButtonElement>('.banner.info button')!.click();
    listRequest((p) => !p.has('after')).flush(page([event({ id: 20 })]));
    fixture.detectChanges();
    expect(el.querySelector('.banner.info')).toBeNull();
    expect(el.querySelectorAll('li.event')).toHaveLength(1);
    fixture.destroy();
  });

  it('explains an empty timeline and a failed load', async () => {
    setup();
    const { fixture, el } = await render(page([]));
    expect(el.textContent).toContain('Nothing has happened yet.');

    (fixture.componentInstance as unknown as { load(): void }).load();
    listRequest().flush({ error: 'boom' }, { status: 503, statusText: 'Unavailable' });
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')?.textContent).toContain('The server is unavailable');
  });
});
