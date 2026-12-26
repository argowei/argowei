import { Directive, ElementRef, afterRenderEffect, computed, inject } from '@angular/core';
import { Router, UrlTree } from '@angular/router';

@Directive({
  selector: 'main[appPageContent]',
  exportAs: 'appPageContent',
  host: { tabindex: '-1', '[attr.aria-label]': 'label()' },
})
export class PageContent {
  private readonly router = inject(Router);
  private readonly main = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
  protected readonly label = computed(() => {
    if (!this.router.lastSuccessfulNavigation()) return null;
    return this.router.routerState.snapshot.root.firstChild?.title ?? null;
  });

  constructor() {
    afterRenderEffect(() => {
      const current = this.router.lastSuccessfulNavigation();
      const previous = current?.previousNavigation?.finalUrl;
      const next = current?.finalUrl;
      // Leave initial load, history traversal and fragment targets to the browser.
      if (current?.trigger !== 'imperative' || !previous || !next || next.fragment) return;
      // Query-only changes, such as inventory filters, stay in the current view.
      if (new UrlTree(next.root).toString() !== new UrlTree(previous.root).toString()) this.focus();
    });
  }

  focus(): void {
    this.main.focus({ preventScroll: true });
    window.scrollTo({ left: 0, top: 0, behavior: 'instant' });
  }
}
