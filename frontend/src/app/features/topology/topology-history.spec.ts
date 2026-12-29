import { Location } from '@angular/common';
import { provideLocationMocks } from '@angular/common/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { NavigationEnd, Router } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { BehaviorSubject, ReplaySubject, filter, firstValueFrom, of, tap } from 'rxjs';

import * as graph from '../../../../public/topology-graph.js';
import { AuthService } from '../../core/auth.service';
import { DevicesService } from '../../core/devices.service';
import { ObservationsService } from '../../core/observations.service';
import { device, providePageTesting } from '../../testing';
import { LOAD_TOPOLOGY, Topology } from './topology';

@Component({ template: '' })
class Profile {}

describe('Topology history', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function render() {
    // Exercise the real renderer and router without painting a canvas in jsdom.
    const viewport = { matches: false, addEventListener: vi.fn() };
    vi.stubGlobal('matchMedia', () => viewport);
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe = vi.fn();
        disconnect = vi.fn();
      },
    );
    vi.stubGlobal('requestAnimationFrame', () => 1);
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);

    const devices = [1, 2, 3, 4, 5].map((id) => device({ id, label: 'Lab ' + id }));
    const interfaces = [
      { name: 'empty', devices: {} },
      {
        name: 'lab',
        devices: Object.fromEntries(
          devices.map(({ id }) => [id, { states: ['STALE'], tcpSessions: 0 }]),
        ),
      },
    ];
    const feed = new BehaviorSubject({ state: 'live', snapshot: { interfaces }, notice: '' });
    const inventoryLoaded = new ReplaySubject<void>(1);
    TestBed.configureTestingModule({
      providers: [
        ...providePageTesting(),
        provideLocationMocks(),
        { provide: LOAD_TOPOLOGY, useValue: async () => graph },
        {
          provide: DevicesService,
          useValue: { list: () => of(devices).pipe(tap(() => inventoryLoaded.next())) },
        },
        {
          provide: ObservationsService,
          useValue: { watch: () => feed },
        },
      ],
    });
    const router = TestBed.inject(Router);
    router.resetConfig([
      { path: 'topology', component: Topology },
      { path: 'devices/:id', component: Profile },
    ]);
    router.setUpLocationChangeListener();
    const auth = TestBed.inject(AuthService);
    auth.session.set({ kind: 'authenticated', username: 'operator' });
    const harness = await RouterTestingHarness.create('/topology');
    const location = TestBed.inject(Location);
    const find = (selector: string) =>
      harness.routeNativeElement!.querySelector<HTMLElement>(selector)!;
    const link = () => find('#inventory-link').getAttribute('href');
    const search = () => find('#find-device') as HTMLInputElement;
    const scope = () => find('#scope') as HTMLSelectElement;
    const navigate = async (action: () => void) => {
      const completed = firstValueFrom(
        router.events.pipe(filter((event) => event instanceof NavigationEnd)),
      );
      action();
      await completed;
      await harness.fixture.whenStable();
    };
    // The observation feed populates the scope before the first inventory
    // poll. Wait for that poll, then let Angular apply the selected RouterLink.
    await firstValueFrom(inventoryLoaded);
    expect(scope().options.length).toBe(2);
    scope().value = 'lab';
    scope().dispatchEvent(new Event('change'));
    await harness.fixture.whenStable();
    expect(link()).toBe('/devices/1');
    const open = () => navigate(() => find('#inventory-link').click());
    const back = () => navigate(() => location.back());
    return {
      feed,
      viewport,
      devices,
      location,
      auth,
      find,
      search,
      scope,
      link,
      open,
      back,
      harness,
      navigate,
    };
  }

  it('keeps the selected peer as a source drops out and recovers', async () => {
    const { feed, find, link } = await render();
    find('#peers li:nth-child(2) button').click();
    await vi.waitFor(() => expect(link()).toBe('/devices/2'));
    const live = feed.value;
    feed.next({ ...live, notice: 'IPv6 default routes unavailable' });
    const status = find('#live-status[role="status"]');
    expect(status.textContent).toBe('Partial');
    expect(find('#observation-notice').textContent).toBe('IPv6 default routes unavailable');
    expect(find('#device-live').hidden).toBe(false);
    expect(find('#device-live').textContent).toContain('STALE');
    expect(link()).toBe('/devices/2');
    feed.next(live);
    expect(status.textContent).toBe('Live');
    expect(find('#observation-notice').textContent).toBe('');
    const announcement = status.firstChild;
    feed.next(live);
    expect(status.firstChild).toBe(announcement);
    expect(link()).toBe('/devices/2');
  });

  it('restores a filtered selection on Back without serializing the search', async () => {
    const { find, search, scope, location, link, open, back } = await render();
    search().value = 'Lab 4';
    search().dispatchEvent(new Event('input'));
    await vi.waitFor(() => expect(link()).toBe('/devices/4'));
    await open();
    expect(location.path()).toBe('/devices/4');
    expect(JSON.stringify(location.getState())).not.toContain('Lab 4');
    await back();
    await vi.waitFor(() => expect(link()).toBe('/devices/4'));
    expect(location.path()).toBe('/topology');
    expect(JSON.stringify(location.getState())).not.toContain('Lab 4');
    expect(scope().value).toBe('lab');
    expect(search().value).toBe('Lab 4');
    expect(document.activeElement).toBe(find('#inventory-link'));
  });

  it('locates the selected ID after resize and reordering, then handles its removal', async () => {
    const { viewport, devices, find, link, open, back } = await render();
    find('#next-page').click();
    await vi.waitFor(() => expect(link()).toBe('/devices/5'));
    await open();
    viewport.matches = true;
    devices[4].display_name = 'A renamed device';
    await back();
    await vi.waitFor(() => expect(link()).toBe('/devices/5'));
    expect(find('#counts').textContent).toBe('1–3 of 5');
    expect(find('#device-name').textContent).toBe('A renamed device');
    await open();
    devices.pop();
    await back();
    await vi.waitFor(() => expect(link()).toBe('/devices/1'));
    expect(find('#device-name').textContent).toBe('Lab 1');
    expect(document.activeElement).not.toBe(find('#inventory-link'));
  });

  it('keeps a fresh visit independent of an earlier history entry', async () => {
    const { harness, search, scope, link, open, back } = await render();
    search().value = 'Lab 2';
    search().dispatchEvent(new Event('input'));
    await vi.waitFor(() => expect(link()).toBe('/devices/2'));
    await open();
    await harness.navigateByUrl('/topology');
    await vi.waitFor(() => expect(scope().value).toBe('empty'));
    expect(search().value).toBe('');
    await back();
    await back();
    await vi.waitFor(() => expect(link()).toBe('/devices/2'));
    expect(search().value).toBe('Lab 2');
  });

  it('ignores a prior document’s entry even if the router navigation ID matches', async () => {
    const { location, search, scope, link, open, back } = await render();
    search().value = 'Lab 3';
    search().dispatchEvent(new Event('input'));
    await vi.waitFor(() => expect(link()).toBe('/devices/3'));
    const state = location.getState() as { navigationId: number; topologyVisit: string };
    expect(state.navigationId).toBeGreaterThan(0);
    expect(state.topologyVisit).toBeTruthy();
    location.replaceState('/topology', '', { ...state, topologyVisit: 'prior-document' });
    await open();
    await back();
    await vi.waitFor(() => expect(scope().value).toBe('empty'));
    expect(search().value).toBe('');
    expect(link()).toBeNull();
  });

  it('does not focus another device if the selection changes during navigation', async () => {
    const { find, search, link, navigate, back } = await render();
    await navigate(() => {
      find('#inventory-link').click();
      search().value = 'Lab 3';
      search().dispatchEvent(new Event('input'));
    });
    await back();
    await vi.waitFor(() => expect(link()).toBe('/devices/3'));
    expect(document.activeElement).not.toBe(find('#inventory-link'));
  });

  it('leaves the previous visit behind after a new login with the same username', async () => {
    const { auth, scope, search, link, open, back } = await render();
    search().value = 'Lab 3';
    search().dispatchEvent(new Event('input'));
    await vi.waitFor(() => expect(link()).toBe('/devices/3'));
    await open();
    auth.markExpired();
    auth.session.set({ kind: 'authenticated', username: 'operator' });
    await back();
    await vi.waitFor(() => expect(scope().value).toBe('empty'));
    expect(search().value).toBe('');
    expect(link()).toBeNull();
  });
});
