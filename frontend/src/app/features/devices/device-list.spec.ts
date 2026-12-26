import { HttpTestingController } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { DEVICE_POLL_MS } from '../../core/devices.service';
import { Device } from '../../core/device.models';
import { Group } from '../../core/group.models';
import { ObservationSnapshot } from '../../core/observations.service';
import { device, group, providePageTesting, sleep } from '../../testing';
import { DeviceList } from './device-list';

const tv = device({
  id: 1,
  label: 'Living room TV',
  vendor: 'Samsung',
  trust_level: 'restricted',
  device_type: 'iot',
  group_id: 4,
  group: { id: 4, name: 'IoT' },
  last_seen: '2026-01-01T11:00:00Z',
});
const printer = device({
  id: 2,
  label: 'Office printer',
  trust_level: 'normal',
  device_type: 'printer',
  last_seen: '2026-01-01T12:00:00Z',
});
const phone = device({
  id: 3,
  label: 'Phone',
  is_online: false,
  trust_level: 'suspicious',
  last_seen: '2026-01-01T08:00:00Z',
});
const groups: Group[] = [group(1, 'Unassigned'), group(4, 'IoT')];

interface Rendered {
  fixture: ComponentFixture<DeviceList>;
  http: HttpTestingController;
  el: HTMLElement;
}

describe('DeviceList', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [...providePageTesting(), { provide: DEVICE_POLL_MS, useValue: 0 }],
    });
  });

  afterEach(() => TestBed.inject(HttpTestingController).verify());

  async function render(
    devices: Device[] | 'error' = [tv, printer, phone],
    snapshot: ObservationSnapshot = { checkedAt: null, interfaces: [] },
  ): Promise<Rendered> {
    const fixture = TestBed.createComponent(DeviceList);
    const http = TestBed.inject(HttpTestingController);
    fixture.detectChanges();
    if (vi.isFakeTimers()) await vi.advanceTimersByTimeAsync(5);
    else await sleep();

    for (const observation of http.match('/api/observations')) {
      observation.flush(snapshot);
    }
    const list = http.expectOne('/api/devices');
    // Answer groups first: forkJoin cancels the other request once one fails.
    http.expectOne('/api/groups').flush(groups);
    if (devices === 'error') {
      list.flush({ error: 'boom' }, { status: 503, statusText: 'Unavailable' });
    } else {
      list.flush(devices);
    }
    fixture.detectChanges();
    return { fixture, http, el: fixture.nativeElement as HTMLElement };
  }

  const names = (el: HTMLElement) =>
    Array.from(el.querySelectorAll('tbody th a')).map((a) => a.textContent?.trim());

  function type(r: Rendered, selector: string, value: string): void {
    const input = r.el.querySelector<HTMLInputElement>(selector)!;
    input.value = value;
    input.dispatchEvent(new Event('input'));
    r.fixture.detectChanges();
  }

  function choose(r: Rendered, selector: string, value: string): void {
    const select = r.el.querySelector<HTMLSelectElement>(selector)!;
    select.value = value;
    select.dispatchEvent(new Event('change'));
    r.fixture.detectChanges();
  }

  it('shows a loading state until the devices arrive', () => {
    const fixture = TestBed.createComponent(DeviceList);
    fixture.detectChanges();
    expect(fixture.nativeElement.textContent).toContain('Loading devices');
  });

  it('lists devices most recently seen first, linking to each detail page', async () => {
    const r = await render();

    expect(names(r.el)).toEqual(['Office printer', 'Living room TV', 'Phone']);
    expect(r.el.querySelector<HTMLAnchorElement>('tbody th a')!.getAttribute('href')).toBe(
      '/devices/2',
    );
    expect(r.el.textContent).toContain('3 of 3');
  });

  describe('keyboard focus during inventory refresh', () => {
    beforeEach(() => {
      vi.useFakeTimers();
      TestBed.overrideProvider(DEVICE_POLL_MS, { useValue: 1_000 });
    });

    afterEach(() => {
      vi.useRealTimers();
    });

    const link = (r: Rendered, id: number) =>
      r.el.querySelector<HTMLAnchorElement>(`tbody a[href="/devices/${id}"]`)!;

    async function refresh(r: Rendered, devices: Device[], beforeRender?: () => void) {
      await vi.advanceTimersByTimeAsync(1_000);
      r.http.expectOne('/api/groups').flush(groups);
      r.http.expectOne('/api/devices').flush(devices);
      beforeRender?.();
      r.fixture.detectChanges();
    }

    it('follows the same device from last to first', async () => {
      const r = await render();
      link(r, phone.id).focus();
      await refresh(r, [tv, printer, { ...phone, last_seen: '2026-01-01T13:00:00Z' }]);
      expect(names(r.el)[0]).toBe('Phone');
      expect(document.activeElement).toBe(link(r, phone.id));
    });

    it('uses the next surviving device in the original order even if it moved', async () => {
      const r = await render();
      link(r, tv.id).focus();
      await refresh(r, [printer, { ...phone, last_seen: '2026-01-01T13:00:00Z' }]);
      expect(names(r.el)).toEqual(['Phone', 'Office printer']);
      expect(document.activeElement).toBe(link(r, phone.id));
    });

    it('falls back to the previous surviving link when the last rows disappear', async () => {
      const r = await render();
      link(r, phone.id).focus();
      await refresh(r, [printer]);
      expect(document.activeElement).toBe(link(r, printer.id));
    });

    it('returns to the filters when the last matching device leaves the results', async () => {
      const r = await render();
      choose(r, '#type', 'printer');
      link(r, printer.id).focus();
      await refresh(r, [tv, phone]);
      expect(r.el.textContent).toContain('No device matches');
      expect(document.activeElement).toBe(r.el.querySelector('#search'));
    });

    it('respects a move to another control before the new rows render', async () => {
      const r = await render();
      const search = r.el.querySelector<HTMLInputElement>('#search')!;
      link(r, printer.id).focus();
      await refresh(r, [tv, phone], () => search.focus());
      expect(document.activeElement).toBe(search);
    });

    it('follows a newly focused device that moves before the next paint', async () => {
      const r = await render();
      link(r, tv.id).focus();
      await refresh(r, [tv, printer, { ...phone, last_seen: '2026-01-01T13:00:00Z' }], () =>
        link(r, phone.id).focus(),
      );
      expect(document.activeElement).toBe(link(r, phone.id));
    });

    it('does not focus an unrelated replacement at the same position', async () => {
      const r = await render([printer]);
      link(r, printer.id).focus();
      await refresh(r, [phone]);
      expect(names(r.el)).toEqual(['Phone']);
      expect(document.activeElement).toBe(r.el.querySelector('#search'));
    });
  });

  it('keeps observed sessions visible and clears the partial notice on recovery', async () => {
    const sources = {
      neighborCache: true,
      ipv4DefaultRoutes: true,
      ipv6DefaultRoutes: false,
      tcpSessions: true,
    };
    const snapshot = {
      checkedAt: '2026-01-01T11:00:00Z',
      sources,
      interfaces: [
        {
          name: 'lan0',
          devices: {
            [tv.id]: { gateway: false, mappingChanged: false, states: ['STALE'], tcpSessions: 1 },
          },
        },
      ],
    };
    const r = await render([tv], snapshot);
    const pill = r.el.querySelector('.feed-pill')!;
    expect(pill.textContent?.trim()).toBe('Partial');
    expect(r.el.querySelector('[role="status"].observation-context')?.textContent).toContain(
      'IPv6 default routes unavailable',
    );
    expect(r.el.querySelector('.col-live')?.textContent).toContain('1 TCP session');

    document.dispatchEvent(new Event('visibilitychange'));
    r.http
      .expectOne('/api/observations')
      .flush({ ...snapshot, sources: { ...sources, ipv6DefaultRoutes: true } });
    r.fixture.detectChanges();
    expect(pill.textContent?.trim()).toBe('Live');
    expect(r.el.textContent).not.toContain('IPv6 default routes unavailable');
  });

  it('downloads only the visible devices with snapshot metadata and no notes', async () => {
    const r = await render([tv, { ...printer, notes: 'private note' }, phone]);
    choose(r, '#status', 'online');
    const create = vi.fn<(data: Blob) => string>().mockReturnValue('blob:argowei-inventory');
    const revoke = vi.fn();
    vi.stubGlobal(
      'URL',
      class extends URL {
        static override createObjectURL = create;
        static override revokeObjectURL = revoke;
      },
    );
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockReturnValue(undefined);

    try {
      r.el.querySelector<HTMLButtonElement>('.export')!.click();
      expect(click).toHaveBeenCalledOnce();
      expect((click.mock.instances[0] as HTMLAnchorElement).download).toMatch(
        /^argowei-inventory-\d{4}-\d{2}-\d{2}\.json$/,
      );
      const blob = create.mock.calls[0][0];
      const contents = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(blob);
      });
      const data = JSON.parse(contents);
      expect(data).toMatchObject({
        schema_version: 1,
        snapshot_loaded_at: expect.any(String),
        exported_at: expect.any(String),
        stale: false,
        filter: { status: 'online' },
        sort: { key: 'last_seen', direction: 'desc' },
        devices: [{ id: printer.id, last_seen: printer.last_seen }, { id: tv.id }],
      });
      expect(contents).not.toContain('private note');
      await sleep();
      expect(revoke).toHaveBeenCalledWith('blob:argowei-inventory');
    } finally {
      vi.unstubAllGlobals();
      click.mockRestore();
    }
  });

  it('shows the device type in its own column', async () => {
    const r = await render();
    const types = Array.from(r.el.querySelectorAll('tbody td.col-type > span:first-child')).map(
      (td) => td.textContent?.trim(),
    );

    expect(types).toEqual(['Printer', 'IoT device', 'Unknown']);
  });

  it('keeps address text intact and allows line breaks between IPv6 groups', async () => {
    const v4 = {
      id: 1,
      device_id: tv.id,
      ip_address: '198.51.100.254',
      protocol: 'V4' as const,
      source: 'Arp' as const,
      first_seen: tv.first_seen,
      last_seen: tv.first_seen,
    };
    const v6 = {
      ...v4,
      id: 2,
      ip_address: '2001:db8:feed::1234:abcd',
      protocol: 'V6' as const,
      source: 'Ndp' as const,
      last_seen: tv.last_seen,
    };
    const r = await render([
      { ...tv, addresses: [v4, v6] },
      { ...printer, addresses: [{ ...v4, device_id: printer.id }] },
      phone,
    ]);
    const cells = r.el.querySelectorAll('tbody .col-ip code');
    expect(Array.from(cells, (cell) => cell.textContent)).toEqual([
      v4.ip_address,
      v6.ip_address + ' +1',
      '—',
    ]);
    expect(cells[0].querySelector('wbr')).toBeNull();
    for (const br of cells[1].querySelectorAll('wbr')) br.replaceWith('|');
    expect(cells[1].textContent).toBe('2001:|db8:|feed::|1234:|abcd +1');
  });

  it('shows status and trust as text, not just colour', async () => {
    const r = await render();
    const rows = Array.from(r.el.querySelectorAll('tbody tr')).map((row) => row.textContent);

    expect(rows[0]).toContain('Online');
    expect(rows[0]).toContain('normal');
    expect(rows[2]).toContain('Offline');
    expect(rows[2]).toContain('suspicious');
  });

  it('explains an empty installation', async () => {
    const r = await render([]);

    expect(r.el.textContent).toContain('No devices yet');
    expect(r.el.querySelector('table')).toBeNull();
  });

  it('shows an error with a retry button, and retry loads again', async () => {
    const r = await render('error');

    expect(r.el.querySelector('[role=alert]')!.textContent).toContain('server is unavailable');
    r.el.querySelector<HTMLButtonElement>('[role=alert] button')!.click();
    r.fixture.detectChanges();
    await sleep();

    r.http.expectOne('/api/devices').flush([tv]);
    r.http.expectOne('/api/groups').flush(groups);
    r.fixture.detectChanges();
    expect(names(r.el)).toEqual(['Living room TV']);
  });

  it('filters by search text', async () => {
    const r = await render();

    type(r, '#search', 'samsung');
    expect(names(r.el)).toEqual(['Living room TV']);
    expect(r.el.textContent).toContain('1 of 3');

    type(r, '#search', 'office');
    expect(names(r.el)).toEqual(['Office printer']);
  });

  it('filters by status, trust and group', async () => {
    const r = await render();

    choose(r, '#status', 'offline');
    expect(names(r.el)).toEqual(['Phone']);

    choose(r, '#status', 'all');
    choose(r, '#type', 'printer');
    expect(names(r.el)).toEqual(['Office printer']);

    choose(r, '#type', 'all');
    choose(r, '#trust', 'restricted');
    expect(names(r.el)).toEqual(['Living room TV']);

    choose(r, '#trust', 'all');
    choose(r, '#group', '4');
    expect(names(r.el)).toEqual(['Living room TV']);

    choose(r, '#group', '1');
    expect(names(r.el)).toEqual(['Office printer', 'Phone']);
  });

  it('shows removable filters and links profiles with only the two public facets', async () => {
    const r = await render();
    const link = () => r.el.querySelector('tbody th a')!.getAttribute('href');
    const chips = () => Array.from(r.el.querySelectorAll<HTMLButtonElement>('.filter-chip'));
    type(r, '#search', 'Office');
    choose(r, '#status', 'online');
    choose(r, '#trust', 'normal');
    choose(r, '#type', 'printer');
    choose(r, '#group', '1');
    expect(chips().map((button) => button.querySelector('.filter-value')!.textContent)).toEqual([
      'Online',
      'Normal',
      'Printer',
      'Unassigned',
    ]);
    expect(link()).toBe('/devices/2?status=online&trust=normal');
    chips()[0].click();
    r.fixture.detectChanges();
    expect(document.activeElement).toBe(chips()[0]);
    expect(link()).toBe('/devices/2?trust=normal');
    expect(r.el.querySelector<HTMLInputElement>('#search')!.value).toBe('Office');
    r.el.querySelector<HTMLButtonElement>('.clear-all')!.click();
    r.fixture.detectChanges();
    expect(chips()).toHaveLength(0);
    expect(names(r.el)).toHaveLength(3);
    expect(link()).toBe('/devices/2');
  });

  it('returns focus to the search field when the last desktop chip disappears', async () => {
    const r = await render();
    choose(r, '#trust', 'review');
    const control = r.el.querySelector<HTMLButtonElement>('.filter-chip')!;
    expect(control.textContent).toContain('Needs review');
    expect(control.querySelector('.visually-hidden')?.textContent).toBe('Remove filter');
    control.click();
    r.fixture.detectChanges();
    expect(document.activeElement).toBe(r.el.querySelector('#search'));
    expect(r.el.querySelector('.applied-filters')).toBeNull();
    expect(names(r.el)).toHaveLength(3);
  });

  it('only reports an empty review for a fresh inventory without additional filters', async () => {
    const r = await render([tv, printer]);
    choose(r, '#trust', 'review');
    expect(r.el.textContent).toContain('No devices need review');
    type(r, '#search', 'narrow');
    expect(r.el.textContent).toContain('No device matches');
    type(r, '#search', '');
    choose(r, '#status', 'offline');
    expect(r.el.textContent).not.toContain('No devices need review');
    choose(r, '#status', 'all');
    (r.fixture.componentInstance as unknown as { reload(): void }).reload();
    await sleep();
    r.http.expectOne('/api/groups').flush(groups);
    r.http.expectOne('/api/devices').flush({}, { status: 503, statusText: 'Unavailable' });
    r.fixture.detectChanges();
    expect(r.el.querySelector('[role=alert]')!.textContent).toContain('last known data');
    expect(r.el.textContent).not.toContain('No devices need review');
  });

  it('says when nothing matches and clears the filters', async () => {
    const r = await render();

    type(r, '#search', 'does not exist');
    expect(r.el.textContent).toContain('No device matches these filters');

    r.el.querySelector<HTMLButtonElement>('.state button')!.click();
    r.fixture.detectChanges();
    expect(names(r.el)).toHaveLength(3);
    expect(r.el.querySelector<HTMLInputElement>('#search')!.value).toBe('');
  });

  it('sorts by a column and toggles the direction, announcing it', async () => {
    const r = await render();
    const header = (label: string) =>
      Array.from(r.el.querySelectorAll<HTMLElement>('thead th')).find((th) =>
        th.textContent?.includes(label),
      )!;

    header('Name').querySelector('button')!.click();
    r.fixture.detectChanges();
    expect(names(r.el)).toEqual(['Living room TV', 'Office printer', 'Phone']);
    expect(header('Name').getAttribute('aria-sort')).toBe('ascending');
    expect(header('Recorded status').getAttribute('aria-sort')).toBe('none');

    header('Name').querySelector('button')!.click();
    r.fixture.detectChanges();
    expect(names(r.el)).toEqual(['Phone', 'Office printer', 'Living room TV']);
    expect(header('Name').getAttribute('aria-sort')).toBe('descending');
  });

  it('summarises the inventory and filters from a tile', async () => {
    const r = await render();
    const tile = (label: string) =>
      Array.from(r.el.querySelectorAll<HTMLButtonElement>('app-device-summary button.tile')).find(
        (button) => button.textContent?.includes(label),
      )!;

    // Two of the three fixtures are online, and the phone is offline.
    expect(tile('Recorded online').textContent).toContain('2');
    expect(tile('Recorded offline').textContent).toContain('1');

    tile('Recorded offline').click();
    r.fixture.detectChanges();
    expect(names(r.el)).toEqual(['Phone']);
    expect(tile('Recorded offline').getAttribute('aria-pressed')).toBe('true');

    // Clicking the active tile again returns to the unfiltered list, so a tile
    // is a toggle rather than a one-way trip.
    tile('Recorded offline').click();
    r.fixture.detectChanges();
    expect(names(r.el)).toHaveLength(3);
    expect(tile('Recorded offline').getAttribute('aria-pressed')).toBe('false');
  });

  it('opens exactly the unknown and suspicious devices counted by the review tile', async () => {
    const r = await render([
      tv,
      phone,
      device({ id: 9, label: 'New device', trust_level: 'unknown' }),
    ]);
    const tile = r.el.querySelector<HTMLButtonElement>('app-device-summary li:last-child button')!;
    expect(tile.textContent).toContain('2');
    tile.click();
    r.fixture.detectChanges();
    expect(names(r.el).sort()).toEqual(['New device', 'Phone']);
    expect(r.el.querySelector<HTMLSelectElement>('#trust')?.value).toBe('review');
    choose(r, '#trust', 'unknown');
    expect(names(r.el)).toEqual(['New device']);
    expect(tile.getAttribute('aria-pressed')).toBe('false');
  });

  it('offers no summary before any device is known', async () => {
    const r = await render([]);
    expect(r.el.querySelector('app-device-summary')).toBeNull();
  });

  it('keeps showing devices when a refresh fails', async () => {
    const r = await render();

    r.el.querySelector<HTMLButtonElement>('button.sort')!.click();
    // A manual reload that fails must not wipe the table.
    (r.fixture.componentInstance as unknown as { reload(): void }).reload();
    await sleep();
    const failing = r.http.expectOne('/api/devices');
    r.http.expectOne('/api/groups').flush(groups);
    failing.flush({}, { status: 503, statusText: 'Unavailable' });
    r.fixture.detectChanges();

    expect(names(r.el)).toHaveLength(3);
    expect(r.el.querySelector('.banner')!.textContent).toContain('last known data');
  });
});
