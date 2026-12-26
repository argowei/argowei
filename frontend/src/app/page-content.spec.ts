import { Location } from '@angular/common';
import { provideLocationMocks } from '@angular/common/testing';
import { Component, PendingTasks } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import {
  Event,
  NavigationEnd,
  NavigationStart,
  Router,
  RouterOutlet,
  Scroll,
  provideRouter,
} from '@angular/router';
import { Subject, filter, firstValueFrom } from 'rxjs';

import { routes } from './app.routes';
import { PageContent } from './page-content';
import { pageNames, pageTitle } from './page-titles';

@Component({ template: '<input aria-label="Filter" />' })
class View {}

@Component({
  imports: [PageContent, RouterOutlet],
  template: `
    <button type="button" (click)="content.focus()">Skip to main content</button>
    <main appPageContent #content="appPageContent"><router-outlet /></main>
  `,
})
class Workspace {}

describe('dashboard navigation', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideLocationMocks(),
        provideRouter([
          { path: 'devices', title: 'Devices', component: View },
          { path: 'devices/:id', title: 'Device details', component: View },
          { path: 'blocked', component: View, canActivate: [() => false] },
        ]),
      ],
    });
    vi.stubGlobal('scrollTo', vi.fn());
  });

  afterEach(() => vi.unstubAllGlobals());

  async function render() {
    const fixture = TestBed.createComponent(Workspace);
    const el: HTMLElement = fixture.nativeElement;
    const router = TestBed.inject(Router);
    router.setUpLocationChangeListener();
    const visit = async (url: string) => {
      await router.navigateByUrl(url);
      await fixture.whenStable();
    };
    fixture.detectChanges();
    await visit('/devices');
    return { fixture, el, main: el.querySelector('main')!, visit };
  }

  it('titles every view from the route pattern, leaving redirects untouched', () => {
    const views = routes.filter((route) => route.redirectTo === undefined);
    expect(views.map((view) => view.path).sort()).toEqual([...pageNames.keys()].sort());
    for (const view of views) expect(view.title).toBe(pageTitle(view.path!));
    for (const route of routes.filter((route) => route.redirectTo !== undefined)) {
      expect(route.title).toBeUndefined();
    }
  });

  it('offers an explicit skip action without stealing focus on first load', async () => {
    const { el, main } = await render();
    expect(window.scrollTo).not.toHaveBeenCalled();
    expect(document.activeElement).not.toBe(main);
    expect(main.getAttribute('aria-label')).toBe('Devices');
    el.querySelector('button')!.click();
    expect(document.activeElement).toBe(main);
    expect(window.scrollTo).toHaveBeenCalledWith({ left: 0, top: 0, behavior: 'instant' });
  });

  it('starts a new view or a different device at the top after navigation commits', async () => {
    const { main, el, visit } = await render();
    await visit('/devices/5');
    expect(document.activeElement).toBe(main);
    expect(main.getAttribute('aria-label')).toBe('Device details');
    el.querySelector('input')!.focus();
    await visit('/devices/6');
    expect(document.activeElement).toBe(main);
    expect(window.scrollTo).toHaveBeenCalledTimes(2);
  });

  it('leaves filters, anchors and cancelled navigations alone', async () => {
    const { el, visit } = await render();
    const input = el.querySelector('input')!;
    input.focus();
    await visit('/devices?status=offline');
    expect(document.activeElement).toBe(input);
    await visit('/blocked');
    expect(document.activeElement).toBe(input);
    await visit('/devices/7#details');
    expect(window.scrollTo).not.toHaveBeenCalled();
  });

  it('updates the landmark name on Back without forcing a scroll to the top', async () => {
    const { main, fixture, visit } = await render();
    await visit('/devices/5');
    const completed = firstValueFrom(
      TestBed.inject(Router).events.pipe(filter((event) => event instanceof NavigationEnd)),
    );
    TestBed.inject(Location).back();
    await completed;
    await fixture.whenStable();
    expect(main.getAttribute('aria-label')).toBe('Devices');
    expect(window.scrollTo).toHaveBeenCalledTimes(1);
  });
});

@Component({
  imports: [PageContent],
  template: `
    <button type="button" (click)="content.focus()">Skip to main content</button>
    <main appPageContent #content="appPageContent"></main>
  `,
})
class HistoryView {}

describe('asynchronous history restoration', () => {
  const end = new NavigationEnd(2, '/devices', '/devices');

  async function loading() {
    const events = new Subject<Event>();
    const router = {
      events,
      lastSuccessfulNavigation: () => ({ id: end.id }),
      routerState: { snapshot: { root: {} } },
    };
    vi.stubGlobal('scrollTo', vi.fn());
    TestBed.configureTestingModule({ providers: [{ provide: Router, useValue: router }] });
    const fixture = TestBed.createComponent(HistoryView);
    fixture.detectChanges();
    await fixture.whenStable();
    const done = TestBed.inject(PendingTasks).add();
    events.next(new Scroll(end, [0, 1528], null));
    expect(window.scrollTo).not.toHaveBeenCalled();
    return { events, done, fixture };
  }

  afterEach(() => vi.unstubAllGlobals());

  it('restores a deep offset once delayed content is available', async () => {
    const { done, fixture } = await loading();
    done();
    await fixture.whenStable();
    expect(window.scrollTo).toHaveBeenCalledWith({ left: 0, top: 1528, behavior: 'instant' });
  });

  it('honors a skip action while a history destination is still loading at the top', async () => {
    const { done, fixture } = await loading();
    fixture.nativeElement.querySelector('button').click();
    done();
    await fixture.whenStable();
    expect(window.scrollTo).toHaveBeenCalledTimes(1);
    expect(window.scrollTo).toHaveBeenCalledWith({ left: 0, top: 0, behavior: 'instant' });
  });

  it('does not pull the user back after manual scrolling', async () => {
    const { done, fixture } = await loading();
    vi.stubGlobal('scrollY', 60);
    done();
    await fixture.whenStable();
    expect(window.scrollTo).not.toHaveBeenCalled();
  });

  it('cancels the pending scroll if a new navigation starts', async () => {
    const { events, done, fixture } = await loading();
    events.next(new NavigationStart(3, '/alerts'));
    done();
    await fixture.whenStable();
    expect(window.scrollTo).not.toHaveBeenCalled();
  });
});
