import { HttpTestingController, TestRequest } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { ALERT_POLL_MS } from '../../core/alerts.service';
import { Alert, AlertPage, AlertsStatus, SuggestedAction } from '../../core/alerts.models';
import { AlertList } from './alert-list';
import { device, providePageTesting } from '../../testing';

const ACTIONS: SuggestedAction[] = [
  { action: 'trust', label: 'Trust', available: true, effect: 'Sets the trust level to trusted.' },
  {
    action: 'restrict',
    label: 'Restrict',
    available: true,
    effect: 'Sets the trust level to restricted.',
  },
  {
    action: 'block',
    label: 'Block',
    available: false,
    reason: 'Needs gateway or router integration, which is not set up yet.',
  },
  {
    action: 'quarantine',
    label: 'Quarantine',
    available: false,
    reason: 'Needs gateway or router integration, which is not set up yet.',
  },
];

function alert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: 5,
    type: 'device.new',
    severity: 'warning',
    status: 'open',
    created_at: new Date(Date.now() - 5 * 60_000).toISOString(),
    acknowledged_at: null,
    acknowledged_by: null,
    resolved_at: null,
    resolved_by: null,
    device: {
      id: 12,
      display_name: '00:80:77:aa:bb:01',
      mac_address: '00:80:77:aa:bb:01',
      vendor: 'Brother industries, LTD.',
    },
    payload: {
      mac: '00:80:77:aa:bb:01',
      vendor: 'Brother industries, LTD.',
      interface: 'eth0',
      ip: '192.168.1.20',
      suggested_actions: ACTIONS,
    },
    ...overrides,
  };
}

const page = (items: Alert[], next_before: number | null = null): AlertPage => ({
  items,
  next_before,
});

const status = (
  overrides: Partial<AlertsStatus['baseline']> = {},
  counts = { open: 1, acknowledged: 0 },
): AlertsStatus => ({
  ...counts,
  baseline: { state: 'done', window_secs: 0, ends_at: null, ...overrides },
});

interface Rendered {
  fixture: ComponentFixture<AlertList>;
  http: HttpTestingController;
  el: HTMLElement;
}

describe('AlertList', () => {
  let http: HttpTestingController;

  function setup(pollMs = 0): void {
    TestBed.configureTestingModule({
      providers: [...providePageTesting(), { provide: ALERT_POLL_MS, useValue: pollMs }],
    });
    http = TestBed.inject(HttpTestingController);
  }

  afterEach(() => {
    vi.useRealTimers();
    http.verify();
  });

  const list = (view: string, before?: number) =>
    http.expectOne(
      (r) =>
        r.url === '/api/alerts' &&
        r.params.get('status') === view &&
        r.params.get('before') === (before?.toString() ?? null),
    );

  function render(
    first: AlertPage | 'error' = page([alert()]),
    baseline: AlertsStatus = status(),
    pollMs = 0,
  ): Rendered {
    setup(pollMs);
    const fixture = TestBed.createComponent(AlertList);
    fixture.detectChanges();

    const request: TestRequest = list('active');
    if (first === 'error') {
      request.flush({ error: 'boom' }, { status: 503, statusText: 'Unavailable' });
    } else {
      request.flush(first);
    }
    http.expectOne('/api/alerts/status').flush(baseline);
    fixture.detectChanges();
    return { fixture, http, el: fixture.nativeElement as HTMLElement };
  }

  const buttons = (el: HTMLElement) =>
    Array.from(el.querySelectorAll<HTMLButtonElement>('.alert button'));
  const button = (el: HTMLElement, label: string) =>
    buttons(el).find((b) => b.textContent?.trim() === label)!;

  /** After an action the page reloads the list and the counts. */
  function flushReload(r: Rendered, items: Alert[] = []): void {
    list('active').flush(page(items));
    r.http
      .expectOne('/api/alerts/status')
      .flush(status({}, { open: items.length, acknowledged: 0 }));
    r.fixture.detectChanges();
  }

  it('shows a loading state until the alerts arrive', () => {
    setup();
    const fixture = TestBed.createComponent(AlertList);
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toContain('Loading alerts');
    list('active');
    http.expectOne('/api/alerts/status');
  });

  it('shows what appeared, where, and links to the device', () => {
    const { el } = render();

    expect(el.querySelector('h2')!.textContent).toContain('New device');
    const link = el.querySelector<HTMLAnchorElement>('h2 a')!;
    expect(link.getAttribute('href')).toBe('/devices/12');
    expect(link.textContent).toContain('00:80:77:aa:bb:01');
    const meta = el.querySelector('.meta')!.textContent;
    expect(meta).toContain('Brother industries, LTD.');
    expect(meta).toContain('192.168.1.20 on eth0');
    expect(meta).toContain('5 min ago');
    expect(el.querySelector('.pill.st-open')!.textContent).toContain('open');
  });

  it('offers Trust and Restrict, and disables what needs enforcement with the reason', () => {
    const { el } = render();

    expect(button(el, 'Trust').disabled).toBe(false);
    expect(button(el, 'Restrict').disabled).toBe(false);
    for (const label of ['Block', 'Quarantine']) {
      expect(button(el, label).disabled).toBe(true);
      expect(button(el, label).title).toContain('gateway or router');
    }
  });

  it('groups the effects by scope and shares a visible explanation for unavailable actions', () => {
    const { el } = render(page([alert(), alert({ id: 6 })]));
    const notes = new Set<string>();
    for (const card of el.querySelectorAll<HTMLElement>('.alert')) {
      const field = (label: string) => button(card, label).closest('fieldset')!;
      expect(field('Restrict').querySelector('legend')!.textContent).toContain(
        'Set trust and resolve',
      );
      expect(field('Resolve').querySelector('legend')!.textContent).toContain('Alert only');
      const trustId = button(card, 'Trust').getAttribute('aria-describedby');
      expect(card.querySelector('#' + trustId)!.textContent).toContain(
        'Network access stays unchanged',
      );
      const details = card.querySelector('details')!;
      details.querySelector('summary')!.click();
      expect(details.open).toBe(true);
      const note = button(card, 'Block').getAttribute('aria-describedby')!;
      expect(button(card, 'Quarantine').getAttribute('aria-describedby')).toBe(note);
      expect(details.querySelector('#' + note)!.textContent).toContain('gateway or router');
      expect(details.querySelectorAll('.hint')).toHaveLength(1);
      notes.add(note);
    }
    expect(notes.size).toBe(2);
  });

  it('respects disabled classifications and never presents unsupported actions as executable', () => {
    const { el } = render(
      page([
        alert({
          payload: {
            suggested_actions: [
              { action: 'trust', label: 'Trust', available: false, reason: 'Read-only device' },
              { action: 'block', label: 'Block', available: true },
            ],
          },
        }),
      ]),
    );
    expect(button(el, 'Trust').disabled).toBe(true);
    expect(button(el, 'Block').disabled).toBe(true);
    expect(el.querySelector('.alert details')!.textContent).toContain('Read-only device');
    expect(el.querySelector('.alert details')!.textContent).toContain(
      'unavailable in this dashboard',
    );
    expect(button(el, 'Resolve').disabled).toBe(false);
  });

  it('does nothing when a disabled action is triggered', () => {
    const r = render();

    button(r.el, 'Block').click();

    // http.verify() in afterEach fails if a request was sent.
    expect(button(r.el, 'Block').disabled).toBe(true);
  });

  it('explains the empty states', () => {
    const active = render(page([]), status({}, { open: 0, acknowledged: 0 }));
    expect(active.el.textContent).toContain('No active alerts');
    expect(active.el.querySelector('.alerts')).toBeNull();
  });

  it('shows an error with a retry that loads again', () => {
    const r = render('error');

    expect(r.el.querySelector('[role=alert]')!.textContent).toContain('server is unavailable');
    r.el.querySelector<HTMLButtonElement>('[role=alert] button')!.click();
    r.fixture.detectChanges();
    list('active').flush(page([alert()]));
    r.fixture.detectChanges();

    expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
  });

  describe('baseline', () => {
    it('says so while no scan has finished yet', () => {
      const { el } = render(page([]), status({ state: 'pending' }, { open: 0, acknowledged: 0 }));

      const banner = el.querySelector('.banner.info')!;
      expect(banner.getAttribute('role')).toBe('status');
      expect(banner.textContent).toContain('Baseline pending');
      expect(banner.textContent).toContain('first scan');
    });

    it('says so while the network is being learned, and until when', () => {
      const ends = new Date(Date.now() + 3_600_000).toISOString();
      const { el } = render(
        page([]),
        status(
          { state: 'learning', window_secs: 7200, ends_at: ends },
          { open: 0, acknowledged: 0 },
        ),
      );

      const banner = el.querySelector('.banner.info')!;
      expect(banner.textContent).toContain('Learning your network');
      expect(banner.textContent).toContain(new Date(ends).toLocaleString());
    });

    it('shows nothing once the baseline is over', () => {
      const { el } = render();

      expect(el.querySelector('.banner.info')).toBeNull();
    });
  });

  describe('actions', () => {
    it('acknowledges an alert and reloads', () => {
      const r = render();

      button(r.el, 'Acknowledge').click();
      const request = r.http.expectOne('/api/alerts/5/acknowledge');
      expect(request.request.method).toBe('POST');
      request.flush(alert({ status: 'acknowledged', acknowledged_by: 'admin' }));
      flushReload(r, [alert({ status: 'acknowledged', acknowledged_by: 'admin' })]);

      expect(r.el.querySelector('.pill.st-acknowledged')!.textContent).toContain('acknowledged');
      expect(r.el.querySelector('.meta')!.textContent).toContain('acknowledged by admin');
      expect(buttons(r.el).some((b) => b.textContent?.trim() === 'Acknowledge')).toBe(false);
      expect(buttons(r.el).some((b) => b.textContent?.trim() === 'Resolve')).toBe(true);
    });

    it('reloads when the acknowledged alert is already resolved at readback', () => {
      const r = render();
      button(r.el, 'Acknowledge').click();
      r.http.expectOne('/api/alerts/5/acknowledge').flush(alert({ status: 'resolved' }));
      flushReload(r, []);
      expect(r.el.querySelector('.alert')).toBeNull();
      expect(r.el.querySelector('[role=alert]')).toBeNull();
      expect(r.el.textContent).toContain('No active alerts');
    });

    it('does not accept an acknowledged alert as proof of resolution', () => {
      const r = render();
      button(r.el, 'Resolve').click();
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'acknowledged' }));
      r.fixture.detectChanges();
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain(
        'Unexpected alert response',
      );
      expect(button(r.el, 'Resolve').disabled).toBe(false);
    });

    it('resolves an alert, which then leaves the active list', () => {
      const r = render();

      button(r.el, 'Resolve').click();
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      flushReload(r, []);

      expect(r.el.querySelector('.alert')).toBeNull();
      expect(r.el.textContent).toContain('No active alerts');
    });

    it('trusting classifies the device as trusted and then resolves the alert', () => {
      const r = render();

      button(r.el, 'Trust').click();
      const patch = r.http.expectOne('/api/devices/12');
      expect(patch.request.method).toBe('PATCH');
      expect(patch.request.body).toEqual({ trust_level: 'trusted' });
      patch.flush(device({ id: 12, trust_level: 'trusted' }));
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      flushReload(r, []);

      expect(r.el.querySelector('.alert')).toBeNull();
    });

    it('restricting sets the trust level restricted', () => {
      const r = render();

      button(r.el, 'Restrict').click();

      const patch = r.http.expectOne('/api/devices/12');
      expect(patch.request.body).toEqual({ trust_level: 'restricted' });
      patch.flush(device({ id: 12, trust_level: 'restricted' }));
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      flushReload(r, []);
    });

    it('keeps the alert open and says why when classifying the device fails', () => {
      const r = render();

      button(r.el, 'Trust').click();
      r.http
        .expectOne('/api/devices/12')
        .flush({ error: 'no such device' }, { status: 404, statusText: 'Not Found' });
      r.fixture.detectChanges();

      expect(r.el.querySelector('.alert .error')!.textContent).toContain('no longer exists');
      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
      expect(button(r.el, 'Trust').disabled).toBe(false);
    });

    it('shows the saved level, even when a resolution-only retry also fails', () => {
      const r = render();
      button(r.el, 'Restrict').click();
      r.http.expectOne('/api/devices/12').flush(device({ id: 12, trust_level: 'restricted' }));
      for (let attempt = 0; attempt < 2; attempt++) {
        r.http
          .expectOne('/api/alerts/5/resolve')
          .flush(null, { status: 503, statusText: 'Unavailable' });
        r.fixture.detectChanges();
        const feedback = r.el.querySelector('[role=alert]')!.textContent;
        expect(feedback).toContain('Trust level saved as restricted');
        expect(feedback).toContain('Resolution was not confirmed');
        expect(feedback).toContain('Resolve');
        button(r.el, 'Resolve').click();
        r.http.expectNone('/api/devices/12');
      }
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      flushReload(r, []);
      expect(r.el.querySelector('[role=alert]')).toBeNull();
    });

    it('retains the saved trust level if the server responds with a different alert', () => {
      const r = render();
      button(r.el, 'Trust').click();
      r.http.expectOne('/api/devices/12').flush(device({ id: 12, trust_level: 'trusted' }));
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ id: 99, status: 'resolved' }));
      r.fixture.detectChanges();
      const feedback = r.el.querySelector('[role=alert]')!.textContent;
      expect(feedback).toContain('Trust level saved as trusted');
      expect(feedback).toContain('Unexpected alert response');
      expect(button(r.el, 'Resolve').disabled).toBe(false);
    });

    it('does not request resolution if the returned device or trust level differs', () => {
      const r = render();
      for (const response of [
        device({ id: 13, trust_level: 'trusted' }),
        device({ id: 12, trust_level: 'normal' }),
      ]) {
        button(r.el, 'Trust').click();
        r.http.expectOne('/api/devices/12').flush(response);
        r.fixture.detectChanges();
        expect(r.el.querySelector('[role=alert]')!.textContent).toContain(
          'Trust update unconfirmed',
        );
        r.http.expectNone('/api/alerts/5/resolve');
      }
    });

    it('reports the confirmed step when either write times out, without retrying automatically', async () => {
      vi.useFakeTimers();
      const r = render();
      button(r.el, 'Trust').click();
      const update = r.http.expectOne('/api/devices/12');
      await vi.advanceTimersByTimeAsync(10_000);
      r.fixture.detectChanges();
      expect(update.cancelled).toBe(true);
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain(
        'No resolution was requested',
      );
      r.http.expectNone('/api/alerts/5/resolve');

      button(r.el, 'Trust').click();
      r.http.expectOne('/api/devices/12').flush(device({ id: 12, trust_level: 'trusted' }));
      const resolution = r.http.expectOne('/api/alerts/5/resolve');
      await vi.advanceTimersByTimeAsync(10_000);
      r.fixture.detectChanges();
      expect(resolution.cancelled).toBe(true);
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain(
        'Trust level saved as trusted',
      );
      expect(button(r.el, 'Resolve').disabled).toBe(false);
    });

    it('disables the buttons of an alert while its request is running', () => {
      const r = render();

      button(r.el, 'Resolve').click();
      r.fixture.detectChanges();

      expect(buttons(r.el).every((b) => b.disabled)).toBe(true);
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      flushReload(r, []);
    });
  });

  describe('actions on older pages', () => {
    const cards = (r: Rendered) => Array.from(r.el.querySelectorAll<HTMLElement>('.alert'));
    const more = (r: Rendered) => r.el.querySelector<HTMLButtonElement>('.more')!;
    const latest = (r: Rendered) => r.el.querySelector<HTMLButtonElement>('.refresh')!;

    function start(r: Rendered, index: number, label = 'Resolve'): void {
      const control = button(cards(r)[index], label);
      control.focus();
      control.click();
      r.fixture.detectChanges();
    }

    function finish(r: Rendered, id: number, resolved = true): void {
      const step = resolved ? 'resolve' : 'acknowledge';
      r.http
        .expectOne('/api/alerts/' + id + '/' + step)
        .flush(alert({ id, status: resolved ? 'resolved' : 'acknowledged' }));
      r.http.expectOne('/api/alerts/status').flush(status());
      r.fixture.detectChanges();
    }

    it('updates an older card in place and preserves its neighbor, cursor and pause', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      list('active', 9).flush(page([alert({ id: 7 }), alert({ id: 6 })], 6));
      r.fixture.detectChanges();
      const [first, middle, last] = cards(r);

      start(r, 1, 'Acknowledge');
      finish(r, 7, false);
      expect(cards(r)[1]).toBe(middle);
      expect(middle.querySelector('.st-acknowledged')).not.toBeNull();
      expect(document.activeElement).toBe(middle.querySelector('h2'));
      start(r, 1);
      finish(r, 7);
      expect(cards(r)).toEqual([first, last]);
      expect(document.activeElement).toBe(last.querySelector('h2'));
      expect(latest(r).textContent).toContain('Show latest');
      more(r).click();
      list('active', 6).flush(page([alert({ id: 3 })]));
      r.fixture.detectChanges();
      expect(cards(r)).toHaveLength(3);
    });

    it('moves to the previous alert, then Show latest without claiming there are no active alerts', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      list('active', 9).flush(page([alert({ id: 6 })]));
      r.fixture.detectChanges();
      start(r, 1);
      finish(r, 6);
      expect(document.activeElement).toBe(cards(r)[0].querySelector('h2'));
      start(r, 0);
      finish(r, 9);
      expect(document.activeElement).toBe(latest(r));
      expect(r.el.textContent).not.toContain('No active alerts');
      latest(r).click();
      list('active').flush(page([alert({ id: 11 })]));
      r.fixture.detectChanges();
      expect(cards(r)).toHaveLength(1);
      expect(r.el.textContent).not.toContain('Auto-refresh paused');
    });

    it('retains the ongoing older page when an action removes the only loaded row', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      const older = list('active', 9);
      start(r, 0);
      finish(r, 9);
      expect(older.cancelled).toBe(false);
      expect(document.activeElement).toBe(more(r));
      older.flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      expect(cards(r)).toHaveLength(1);
      expect(document.activeElement).toBe(cards(r)[0].querySelector('h2'));
    });

    it('refreshes an older read covering the updated row after Show latest', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      start(r, 1);
      latest(r).click();
      list('active').flush(page([alert({ id: 9 })], 9));
      r.fixture.detectChanges();
      more(r).click();
      const stale = list('active', 9);
      finish(r, 4);
      expect(stale.cancelled).toBe(true);
      list('active', 9).flush(page([alert({ id: 3 })]));
      r.fixture.detectChanges();
      expect(cards(r)).toHaveLength(2);
      expect(cards(r)[1].querySelector('h2')!.id).toBe('alert-3');
    });

    it('finds the surviving heading by ID when two writes finish before rendering', () => {
      const r = render(page([alert({ id: 9 }), alert({ id: 7 })], 7));
      more(r).click();
      list('active', 7).flush(page([alert({ id: 6 })]));
      r.fixture.detectChanges();
      start(r, 0);
      start(r, 1);
      for (const id of [9, 7]) {
        r.http.expectOne('/api/alerts/' + id + '/resolve').flush(alert({ id, status: 'resolved' }));
        r.http.expectOne('/api/alerts/status').flush(status());
      }
      r.fixture.detectChanges();
      expect(cards(r)).toHaveLength(1);
      expect(document.activeElement).toBe(cards(r)[0].querySelector('h2'));
    });

    it('moves from a disappearing Load more to Show latest after an empty response', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      const older = list('active', 9);
      start(r, 0);
      finish(r, 9);
      older.flush(page([]));
      r.fixture.detectChanges();
      expect(document.activeElement).toBe(latest(r));
      expect(r.el.textContent).not.toContain('No active alerts');
    });

    it.each([true, false])(
      'waits for the older page to render before moving focus (has rows: %s)',
      (hasRows) => {
        const r = render(page([alert({ id: 9 })], 9));
        more(r).click();
        const older = list('active', 9);
        start(r, 0);
        older.flush(page(hasRows ? [alert({ id: 4 })] : []));
        finish(r, 9);
        expect(document.activeElement).toBe(hasRows ? cards(r)[0].querySelector('h2') : latest(r));
      },
    );

    it('leaves focus with the reader after a delayed resolution', () => {
      const r = render(page([alert({ id: 9 })], 9));
      more(r).click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      start(r, 1);
      latest(r).focus();
      finish(r, 4);
      expect(document.activeElement).toBe(latest(r));
    });
  });

  describe('views and paging', () => {
    it('switches to resolved alerts, which have no actions', () => {
      const r = render();

      Array.from(r.el.querySelectorAll<HTMLButtonElement>('.view'))
        .find((b) => b.textContent?.includes('Resolved'))!
        .click();
      r.fixture.detectChanges();
      list('resolved').flush(page([alert({ id: 3, status: 'resolved', resolved_by: 'admin' })]));
      r.fixture.detectChanges();

      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
      expect(r.el.querySelector('.meta')!.textContent).toContain('resolved by admin');
      expect(buttons(r.el)).toHaveLength(0);
      expect(r.el.querySelector('.view[aria-pressed=true]')!.textContent).toContain('Resolved');
    });

    it('shows the number of active alerts on the Active tab', () => {
      const { el } = render(page([alert()]), status({}, { open: 2, acknowledged: 1 }));

      expect(el.querySelector('.view .count')!.textContent?.trim()).toBe('3');
    });

    it('loads older alerts on request', () => {
      const r = render(page([alert({ id: 9 })], 9));

      const more = r.el.querySelector<HTMLButtonElement>('button.more')!;
      more.focus();
      more.click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();

      expect(document.activeElement).toBe(r.el.querySelectorAll('.alert h2')[1]);
      expect(r.el.querySelectorAll('.alert')).toHaveLength(2);
      expect(r.el.querySelector('button.more')).toBeNull();
    });

    it('cancels the older active page before showing resolved alerts', () => {
      const r = render(page([alert({ id: 9 })], 9));
      r.el.querySelector<HTMLButtonElement>('.more')!.click();
      const older = list('active', 9);
      r.el.querySelectorAll<HTMLButtonElement>('.view')[1].click();
      expect(older.cancelled).toBe(true);
      list('resolved').flush(page([alert({ id: 4, status: 'resolved' })], 4));
      r.fixture.detectChanges();

      const more = r.el.querySelector<HTMLButtonElement>('.more')!;
      expect(more.getAttribute('aria-disabled')).toBe('false');
      more.click();
      list('resolved', 4).flush(page([alert({ id: 2, status: 'resolved' })]));
      r.fixture.detectChanges();
      expect(r.el.querySelectorAll('.alert.resolved')).toHaveLength(2);
      expect(buttons(r.el)).toHaveLength(0);
    });

    it('drops obsolete reads even when switching straight back to the same view', () => {
      const r = render();
      const [active, resolved] = r.el.querySelectorAll<HTMLButtonElement>('.view');
      resolved.click();
      const first = list('resolved');
      active.click();
      const second = list('active');
      resolved.click();
      const last = list('resolved');
      expect(first.cancelled).toBe(true);
      expect(second.cancelled).toBe(true);
      r.fixture.destroy();
      expect(last.cancelled).toBe(true);
    });

    it('keeps the cursor after a failed older page and clears its warning on retry', () => {
      const r = render(page([alert({ id: 9 })], 9));
      const more = r.el.querySelector<HTMLButtonElement>('.more')!;
      more.click();
      list('active', 9).flush(null, { status: 503, statusText: 'Unavailable' });
      r.fixture.detectChanges();
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain('older alerts');
      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
      more.click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      expect(r.el.querySelector('[role=alert]')).toBeNull();
      expect(r.el.querySelectorAll('.alert')).toHaveLength(2);
    });

    it('gives paging priority over an in-flight poll until the latest page succeeds', async () => {
      vi.useFakeTimers();
      const r = render(page([alert({ id: 9 })], 9), status(), 1000);
      await vi.advanceTimersByTimeAsync(1000);
      const poll = list('active');
      r.el.querySelector<HTMLButtonElement>('.more')!.click();
      expect(poll.cancelled).toBe(true);
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      const refresh = r.el.querySelector<HTMLButtonElement>('.refresh')!;
      expect(refresh.textContent).toContain('Show latest');
      expect(r.el.textContent).toContain('Auto-refresh paused');
      await vi.advanceTimersByTimeAsync(2000);
      r.http.expectNone((req) => req.url === '/api/alerts');

      refresh.click();
      list('active').flush(null, { status: 503, statusText: 'Unavailable' });
      r.fixture.detectChanges();
      expect(r.el.querySelectorAll('.alert')).toHaveLength(2);
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain('Could not refresh');
      expect(refresh.textContent).toContain('Show latest');
      await vi.advanceTimersByTimeAsync(1000);
      r.http.expectNone((req) => req.url === '/api/alerts');

      refresh.click();
      list('active').flush(page([alert({ id: 11 })]));
      r.fixture.detectChanges();
      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
      expect(r.el.querySelector('[role=alert]')).toBeNull();
      expect(r.el.textContent).not.toContain('Auto-refresh paused');
      await vi.advanceTimersByTimeAsync(1000);
      list('active').flush(page([]));
    });

    it('hides an empty all-clear when Refresh fails and recovers on retry', () => {
      const r = render(page([]));
      r.el.querySelector<HTMLButtonElement>('.refresh')!.click();
      list('active').flush(null, { status: 503, statusText: 'Unavailable' });
      r.fixture.detectChanges();
      expect(r.el.textContent).not.toContain('No active alerts');
      expect(r.el.querySelector('[role=alert]')).not.toBeNull();
      r.el.querySelector<HTMLButtonElement>('.refresh')!.click();
      list('active').flush(page([]));
      r.fixture.detectChanges();
      expect(r.el.textContent).toContain('No active alerts');
      expect(r.el.querySelector('[role=alert]')).toBeNull();
    });

    it('keeps focus on a different control and ignores duplicate page requests', () => {
      const r = render(page([alert({ id: 9 })], 9));
      const more = r.el.querySelector<HTMLButtonElement>('.more')!;
      const refresh = r.el.querySelector<HTMLButtonElement>('.refresh')!;
      more.focus();
      more.click();
      r.fixture.detectChanges();
      expect(more.getAttribute('aria-disabled')).toBe('true');
      more.click();
      refresh.focus();
      refresh.click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      expect(document.activeElement).toBe(refresh);
    });

    it('does not take focus back if the user moved after the response but before rendering', () => {
      const r = render(page([alert({ id: 9 })], 9));
      const more = r.el.querySelector<HTMLButtonElement>('.more')!;
      const refresh = r.el.querySelector<HTMLButtonElement>('.refresh')!;
      more.focus();
      more.click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      refresh.focus();
      r.fixture.detectChanges();
      expect(document.activeElement).toBe(refresh);
    });

    it('does not let a pending refresh supersede a successful action', () => {
      const r = render();
      r.el.querySelector<HTMLButtonElement>('.refresh')!.click();
      const refresh = list('active');
      button(r.el, 'Resolve').click();
      r.http.expectOne('/api/alerts/5/resolve').flush(alert({ status: 'resolved' }));
      expect(refresh.cancelled).toBe(true);
      flushReload(r, []);
      expect(r.el.textContent).toContain('No active alerts');
    });

    it('expires a stalled poll and checks for new alerts again at the next interval', async () => {
      vi.useFakeTimers();
      const r = render(page([]), status(), 15_000);
      await vi.advanceTimersByTimeAsync(15_000);
      const pending = list('active');
      await vi.advanceTimersByTimeAsync(10_000);
      r.fixture.detectChanges();
      expect(pending.cancelled).toBe(true);
      expect(r.el.querySelector('[role=alert]')!.textContent).toContain('timed out');
      expect(r.el.textContent).not.toContain('No active alerts');
      await vi.advanceTimersByTimeAsync(5_000);
      list('active').flush(page([alert()]));
      r.fixture.detectChanges();
      expect(r.el.querySelector('[role=alert]')).toBeNull();
      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
    });

    it('unlocks Show latest after a timeout without discarding history', async () => {
      vi.useFakeTimers();
      const r = render(page([alert({ id: 9 })], 9));
      r.el.querySelector<HTMLButtonElement>('.more')!.click();
      list('active', 9).flush(page([alert({ id: 4 })]));
      r.fixture.detectChanges();
      const refresh = r.el.querySelector<HTMLButtonElement>('.refresh')!;
      refresh.click();
      const pending = list('active');
      await vi.advanceTimersByTimeAsync(10_000);
      r.fixture.detectChanges();
      expect(pending.cancelled).toBe(true);
      expect(r.el.querySelectorAll('.alert')).toHaveLength(2);
      expect(refresh.getAttribute('aria-disabled')).toBe('false');
      expect(refresh.textContent).toContain('Show latest');
      refresh.click();
      list('active').flush(page([alert()]));
      r.fixture.detectChanges();
      expect(r.el.querySelectorAll('.alert')).toHaveLength(1);
    });

    it('does not offer more when there is nothing older', () => {
      const { el } = render();

      expect(el.querySelector('button.more')).toBeNull();
    });
  });

  it('describes an alert whose device has since been removed', () => {
    const { el } = render(page([alert({ device: null })]));

    expect(el.querySelector('h2 a')).toBeNull();
    expect(el.querySelector('.meta')!.textContent).toContain('00:80:77:aa:bb:01');
    expect(button(el, 'Trust').disabled).toBe(true);
    expect(button(el, 'Restrict').disabled).toBe(true);
    expect(el.querySelector('.alert details')!.textContent).toContain('no longer in the inventory');
    expect(button(el, 'Acknowledge').disabled).toBe(false);
    expect(button(el, 'Resolve').disabled).toBe(false);
    button(el, 'Trust').click();
  });
});
