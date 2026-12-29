import {
  Component,
  ElementRef,
  afterRenderEffect,
  inject,
  model,
  signal,
  viewChild,
} from '@angular/core';

@Component({
  selector: 'app-review-switch',
  host: {
    '(keydown.escape)': 'close()',
    '(document:click)': 'dismissOutside($event)',
    '(document:focusin)': 'dismissOutside($event)',
  },
  template: `
    <h2 id="recent-title">
      <button
        #trigger
        type="button"
        class="switcher"
        [attr.aria-expanded]="open()"
        aria-controls="change-views"
        (click)="open.set(!open())"
      >
        {{ reviewing() ? 'Since last review' : 'Latest changes' }}
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6" /></svg>
      </button>
    </h2>
    <div id="change-views" class="menu" role="group" aria-label="Change list" [hidden]="!open()">
      <button #latest type="button" [attr.aria-pressed]="!reviewing()" (click)="choose(false)">
        Latest changes
      </button>
      <button #since type="button" [attr.aria-pressed]="reviewing()" (click)="choose(true)">
        Since last review
      </button>
    </div>
  `,
  styles: `
    :host {
      position: relative;
    }
    button {
      display: flex;
      align-items: center;
      margin: 0;
      padding: 0;
      background: transparent;
      color: inherit;
      font: inherit;
      letter-spacing: inherit;
    }
    .switcher {
      min-height: 36px;
      gap: 0.45rem;
    }
    svg {
      width: 0.95rem;
      color: var(--muted);
      fill: none;
      stroke: currentColor;
      stroke-width: 1.8;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .switcher:hover svg {
      color: var(--accent);
    }
    .switcher[aria-expanded='true'] svg {
      transform: rotate(180deg);
    }
    .menu {
      position: absolute;
      z-index: 1;
      top: calc(100% + 4px);
      left: 0;
      width: min(240px, 74vw);
      padding: 5px;
      background: var(--bg-raised);
      border: 1px solid var(--line-strong);
      border-radius: 10px;
      box-shadow: 0 8px 26px #0005;
    }
    .menu button {
      justify-content: space-between;
      width: 100%;
      padding: 0.75rem;
      border-radius: 6px;
      color: var(--text);
      font-size: 0.87rem;
    }
    .menu button:hover,
    .menu button:focus-visible {
      background: var(--bg-hover);
    }
    .menu button[aria-pressed='true'] {
      color: var(--accent);
    }
    .menu button[aria-pressed='true']::after {
      content: '✓';
    }
  `,
})
export class ReviewSwitch {
  readonly reviewing = model(false);
  protected readonly open = signal(false);
  private readonly host = inject(ElementRef<HTMLElement>);
  private readonly trigger = viewChild.required<ElementRef<HTMLButtonElement>>('trigger');
  private readonly latest = viewChild.required<ElementRef<HTMLButtonElement>>('latest');
  private readonly since = viewChild.required<ElementRef<HTMLButtonElement>>('since');

  constructor() {
    afterRenderEffect(() => {
      if (this.open()) (this.reviewing() ? this.since() : this.latest()).nativeElement.focus();
    });
  }

  protected choose(reviewing: boolean): void {
    this.reviewing.set(reviewing);
    this.close();
  }

  protected close(): void {
    if (!this.open()) return;
    this.open.set(false);
    this.trigger().nativeElement.focus();
  }

  protected dismissOutside(event: Event): void {
    if (this.open() && !event.composedPath().includes(this.host.nativeElement))
      this.open.set(false);
  }
}
