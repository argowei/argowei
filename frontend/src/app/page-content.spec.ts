import { Location } from '@angular/common';
import { provideLocationMocks } from '@angular/common/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { NavigationEnd, Router, RouterOutlet, provideRouter } from '@angular/router';
import { filter, firstValueFrom } from 'rxjs';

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

  it('updates the landmark name on Back without overriding history restoration', async () => {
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
