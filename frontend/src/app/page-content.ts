import { ViewportScroller } from '@angular/common';
import {
  ApplicationRef,
  Directive,
  ElementRef,
  afterRenderEffect,
  computed,
  inject,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NavigationStart, Router, Scroll, UrlTree } from '@angular/router';
import { EMPTY, filter, map, switchMap, take, takeUntil } from 'rxjs';

@Directive({
  selector: 'main[appPageContent]',
  exportAs: 'appPageContent',
  host: { tabindex: '-1', '[attr.aria-label]': 'label()' },
})
export class PageContent {
  private readonly router = inject(Router);
  private readonly viewport = inject(ViewportScroller);
  private readonly main = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
  protected readonly label = computed(() => {
    if (!this.router.lastSuccessfulNavigation()) return null;
    return this.router.routerState.snapshot.root.firstChild?.title ?? null;
  });

  constructor() {
    // Stop native history restoration racing the router before a long view exists.
    this.viewport.setHistoryScrollRestoration('manual');
    afterRenderEffect(() => {
      const current = this.router.lastSuccessfulNavigation();
      const previous = current?.previousNavigation?.finalUrl;
      const next = current?.finalUrl;
      // Only a new view gets focus. History navigation restores the previous position below.
      if (current?.trigger !== 'imperative' || !previous || !next || next.fragment) return;
      // Query-only changes, such as inventory filters, stay in the current view.
      if (new UrlTree(next.root).toString() !== new UrlTree(previous.root).toString()) this.focus();
    });

    // A long timeline may be taller than the profile being left. Wait for
    // pending reads and rendering before applying the router's saved offset.
    const app = inject(ApplicationRef);
    const events = this.router.events;
    events
      .pipe(
        filter((event) => event instanceof Scroll),
        switchMap((event) => {
          const position = event.position;
          if (!position || event.anchor || event.scrollBehavior === 'manual') return EMPTY;
          const [, y] = this.viewport.getScrollPosition();
          return app.isStable.pipe(
            filter(Boolean),
            take(1),
            takeUntil(events.pipe(filter((next) => next instanceof NavigationStart))),
            filter(
              () =>
                this.router.lastSuccessfulNavigation()?.id === event.routerEvent.id &&
                this.viewport.getScrollPosition()[1] === y,
            ),
            map(() => position),
          );
        }),
        takeUntilDestroyed(),
      )
      .subscribe((position) => this.viewport.scrollToPosition(position, { behavior: 'instant' }));
  }

  focus(): void {
    this.main.focus({ preventScroll: true });
    this.viewport.scrollToPosition([0, 0], { behavior: 'instant' });
  }
}
