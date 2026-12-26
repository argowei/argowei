import { DatePipe } from '@angular/common';
import {
  Component,
  DestroyRef,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  inject,
  signal,
  viewChild,
  viewChildren,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Observable, Subscription, TimeoutError, switchMap, timeout } from 'rxjs';

import { describeApiError } from '../../core/api-error';
import { ALERT_POLL_MS, AlertsService } from '../../core/alerts.service';
import { Alert, AlertView } from '../../core/alerts.models';
import { DevicesService } from '../../core/devices.service';
import { poll } from '../../core/poll';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { AlertAction, AlertActions, AlertTrustLevel } from './alert-actions';

const REQUEST_TIMEOUT_MS = 10_000;

type ListRead = 'load' | 'poll' | 'refresh' | 'older';

interface ActionFailure {
  detail: string;
  saved?: AlertTrustLevel;
}

/**
 * Alerts, active or resolved, with what can be done about each: acknowledge,
 * resolve, or classify the device (trust, restrict) and resolve in one go.
 */
@Component({
  selector: 'app-alert-list',
  imports: [AlertActions, DatePipe, RouterLink, TimeAgoPipe],
  template: `
    <section class="page">
      <header class="page-head">
        <div>
          <h1>Alerts</h1>
          <p class="page-description">New and unexpected devices compared with your baseline.</p>
        </div>
        <div class="views" role="group" aria-label="Which alerts to show">
          <button
            type="button"
            class="view"
            [attr.aria-pressed]="view() === 'active'"
            (click)="show('active')"
          >
            Active
            @if (activeCount() > 0) {
              <span class="count">{{ activeCount() }}</span>
            }
          </button>
          <button
            type="button"
            class="view"
            [attr.aria-pressed]="view() === 'resolved'"
            (click)="show('resolved')"
          >
            Resolved
          </button>
        </div>
      </header>

      @if (baseline(); as b) {
        @if (b.state === 'pending') {
          <p class="banner info" role="status">
            <strong>Baseline pending.</strong> No scan has finished yet. Devices found in the first
            scan are taken as your baseline and do not raise alerts.
          </p>
        } @else if (b.state === 'learning') {
          <p class="banner info" role="status">
            <strong>Learning your network</strong> until {{ endsAt(b.ends_at) }}. New devices are
            added silently and do not raise alerts until then.
          </p>
        }
      }

      @if (checkedAt(); as checked) {
        <div class="refresh-bar">
          <div>
            <span role="status" class="paused">{{ history() ? 'Auto-refresh paused' : '' }}</span>
            List updated
            <time [attr.datetime]="checked" [title]="checked | date: 'medium'">{{
              checked | date: 'HH:mm:ss'
            }}</time>
          </div>
          <button
            type="button"
            #latest
            class="secondary refresh"
            [attr.aria-disabled]="reading()"
            (click)="refresh()"
          >
            {{ pending() === 'refresh' ? 'Refreshing…' : history() ? 'Show latest' : 'Refresh' }}
          </button>
        </div>
        @if (error()) {
          <p class="banner warn" role="alert">
            Could not refresh. {{ error() }}
            @if (alerts().length) {
              Showing the last known alerts.
            }
          </p>
        }
      }

      @if (pending() === 'load') {
        <p class="state" role="status">Loading alerts…</p>
      } @else if (error() && !checkedAt()) {
        <div class="state" role="alert">
          <p>Could not load alerts. {{ error() }}</p>
          <button type="button" (click)="reload()">Retry</button>
        </div>
      } @else if (!alerts().length && !error()) {
        <div class="state">
          @if (history() || nextBefore() !== null) {
            <p>No alerts left on the loaded pages.</p>
          } @else if (pending()) {
            <p>Refreshing alerts…</p>
          } @else if (view() === 'active') {
            <p><strong>No active alerts.</strong></p>
            <p class="muted">
              You will see an alert here when a device appears that Argowei has not seen before.
            </p>
          } @else {
            <p>No resolved alerts yet.</p>
          }
        </div>
      } @else if (alerts().length) {
        <ul class="alerts">
          @for (alert of alerts(); track alert.id) {
            <li #row class="alert" [class.resolved]="alert.status === 'resolved'">
              <div class="top">
                <span class="pill" [class]="'sev-' + alert.severity">{{ alert.severity }}</span>
                <h2 #heading [id]="'alert-' + alert.id" tabindex="-1">
                  {{ title(alert) }}
                  @if (alert.device; as device) {
                    · <a [routerLink]="['/devices', device.id]">{{ device.display_name }}</a>
                  }
                </h2>
                <span class="pill status" [class]="'st-' + alert.status">{{ alert.status }}</span>
              </div>

              <p class="meta">
                {{ details(alert) }} ·
                <span [title]="alert.created_at">{{ alert.created_at | timeAgo }}</span>
                @if (alert.status === 'acknowledged' && alert.acknowledged_by) {
                  · acknowledged by {{ alert.acknowledged_by }}
                }
                @if (alert.status === 'resolved' && alert.resolved_by) {
                  · resolved by {{ alert.resolved_by }}
                }
              </p>

              @if (alert.status !== 'resolved') {
                <app-alert-actions
                  [alert]="alert"
                  [busy]="busy(alert.id)"
                  (chooseAction)="act(alert, $event, row)"
                />
                @if (failures()[alert.id]; as failure) {
                  <div class="error" [class.partial]="failure.saved" role="alert">
                    @if (failure.saved) {
                      <strong class="saved">Trust level saved as {{ failure.saved }}.</strong>
                      Resolution was not confirmed. Use <strong>Resolve</strong> to retry only that
                      step.
                    }
                    {{ failure.detail }}
                  </div>
                }
              }
            </li>
          }
        </ul>
      }
      @if (olderError()) {
        <p class="banner warn" role="alert">Could not load older alerts. {{ olderError() }}</p>
      }
      @if (nextBefore() !== null) {
        <button
          type="button"
          #more
          class="secondary more"
          [attr.aria-disabled]="reading()"
          (click)="loadMore(more)"
        >
          {{
            pending() === 'older'
              ? 'Loading…'
              : olderError()
                ? 'Retry loading older alerts'
                : 'Load more'
          }}
        </button>
      }
    </section>
  `,
  styles: `
    .page-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      flex-wrap: wrap;
    }
    .page-head h1 {
      margin: 0;
      font-size: 1.6rem;
    }
    .views {
      display: flex;
      gap: 0.4rem;
    }
    .view {
      margin: 0;
      padding: 0.4rem 0.9rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: transparent;
      color: var(--muted);
      font-weight: 600;
      cursor: pointer;
    }
    .view[aria-pressed='true'] {
      color: var(--text);
      background: var(--accent-surface);
      border-color: var(--accent-border);
    }
    .refresh-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.6rem;
      margin-top: 1rem;
      padding: 0.55rem 0.85rem;
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--bg-card);
      font-size: 0.85rem;
      color: var(--muted);
      font-variant-numeric: tabular-nums;
    }
    button.refresh {
      flex-shrink: 0;
      color: var(--text);
    }
    .paused {
      display: block;
      color: var(--warn);
      font-weight: 600;
    }
    [aria-disabled='true'] {
      color: var(--muted);
      cursor: progress;
    }
    .count {
      margin-left: 0.4rem;
      padding: 0 0.45rem;
      border-radius: 1rem;
      background: var(--warn);
      color: var(--bg);
      font-size: 0.75rem;
    }
    .state {
      margin-top: 1rem;
    }
    .alerts {
      list-style: none;
      margin: 1rem 0 0;
      padding: 0;
      display: grid;
      gap: 0.8rem;
    }
    .alert {
      padding: 1rem 1.2rem;
      border: 1px solid var(--border);
      border-radius: 0.8rem;
      background: var(--bg-card);
    }
    .resolved .meta {
      margin-bottom: 0;
    }
    .top {
      display: flex;
      align-items: center;
      gap: 0.7rem;
      flex-wrap: wrap;
    }
    .top h2 {
      margin: 0;
      font-size: 1rem;
      flex: 1 1 12rem;
      overflow-wrap: anywhere;
    }
    .top h2:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 3px;
      scroll-margin-block: 5rem;
    }
    .meta {
      margin: 0.4rem 0 0.8rem;
      color: var(--muted);
      font-size: 0.875rem;
      overflow-wrap: anywhere;
    }
    .error {
      margin-top: 0.6rem;
      line-height: 1.5;
      overflow-wrap: anywhere;
    }
    .partial {
      border-left: 3px solid var(--warn);
      padding-left: 0.75rem;
      color: var(--text);
      font-size: 0.875rem;
    }
    .saved {
      display: block;
      color: var(--warn);
    }
    .pill.sev-warning,
    .pill.st-open {
      color: var(--warn);
      border-color: var(--warn);
    }
    .pill.sev-critical {
      color: var(--danger);
      border-color: var(--danger);
    }
    .pill.st-acknowledged {
      color: var(--accent);
      border-color: var(--accent);
    }
    .more {
      margin-top: 1rem;
    }
    @media (max-width: 580px) {
      .views {
        display: grid;
        width: 100%;
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
      button {
        min-height: 44px;
        overflow-wrap: anywhere;
      }
      .alert {
        padding: 0.9rem;
      }
      .top {
        justify-content: space-between;
      }
      .top h2 {
        flex-basis: 100%;
        order: 1;
      }
      .refresh-bar {
        flex-wrap: wrap;
      }
    }
  `,
})
export class AlertList {
  private readonly api = inject(AlertsService);
  private readonly devices = inject(DevicesService);
  private readonly pollMs = inject(ALERT_POLL_MS);

  protected readonly view = signal<AlertView>('active');
  protected readonly alerts = signal<Alert[]>([]);
  protected readonly nextBefore = signal<number | null>(null);
  protected readonly pending = signal<ListRead | null>(null);
  protected readonly reading = computed(
    () => this.pending() === 'older' || this.pending() === 'refresh',
  );
  protected readonly checkedAt = signal<string | null>(null);
  protected readonly history = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly olderError = signal<string | null>(null);
  private readonly destroyRef = inject(DestroyRef);
  private readonly injector = inject(Injector);
  private readonly headings = viewChildren<ElementRef<HTMLHeadingElement>>('heading');
  private readonly more = viewChild<ElementRef<HTMLButtonElement>>('more');
  private readonly latest = viewChild<ElementRef<HTMLButtonElement>>('latest');
  private currentRead?: Subscription;
  private readonly working = signal<ReadonlySet<number>>(new Set());
  protected readonly failures = signal<Readonly<Record<number, ActionFailure>>>({});

  protected readonly baseline = computed(() => this.api.status()?.baseline ?? null);
  protected readonly activeCount = computed(() => {
    const status = this.api.status();
    return status ? status.open + status.acknowledged : 0;
  });

  constructor() {
    this.reload();
    this.api
      .loadStatus()
      .pipe(takeUntilDestroyed())
      .subscribe({ error: () => undefined });

    // The shell already polls the badge and baseline independently of this list.
    poll(this.pollMs, { immediate: false })
      .pipe(takeUntilDestroyed())
      .subscribe(() => {
        if (!this.pending() && !this.history()) this.read('poll');
      });
  }

  protected show(view: AlertView): void {
    if (this.view() === view) return;
    this.view.set(view);
    this.reload();
  }

  protected reload(): void {
    this.alerts.set([]);
    this.nextBefore.set(null);
    this.checkedAt.set(null);
    this.history.set(false);
    this.error.set(null);
    this.olderError.set(null);
    this.read('load');
  }

  protected refresh(): void {
    if (!this.reading()) this.read('refresh');
  }

  protected loadMore(button: HTMLButtonElement): void {
    if (this.reading() || this.nextBefore() === null) return;
    this.history.set(true);
    this.read('older', button);
  }

  /**
   * Only one read owns the rows and cursor. Cancel even when returning to the
   * same view, and let an explicit page request supersede a background poll.
   * Keep older rows until a replacement has actually arrived.
   */
  private read(kind: ListRead, button?: HTMLButtonElement): void {
    this.currentRead?.unsubscribe();
    this.pending.set(kind);
    const older = kind === 'older';
    this.currentRead = this.api
      .list(this.view(), older ? this.nextBefore() : null)
      .pipe(timeout(REQUEST_TIMEOUT_MS), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (page) => {
          if (older) {
            this.alerts.update((rows) => [...rows, ...page.items]);
            // Do not move focus if the reader left the button during the request.
            if (button?.matches(':focus')) {
              afterNextRender(
                () => {
                  // On the last page the button disappears, leaving focus on the body.
                  const { activeElement, body } = button.ownerDocument;
                  if (activeElement !== button && (button.isConnected || activeElement !== body))
                    return;
                  const target = this.heading(page.items[0]) ?? this.more() ?? this.latest();
                  target?.nativeElement.focus();
                },
                { injector: this.injector },
              );
            }
          } else {
            this.alerts.set(page.items);
            this.checkedAt.set(new Date().toISOString());
            this.history.set(false);
            this.error.set(null);
          }
          this.olderError.set(null);
          this.nextBefore.set(page.next_before);
          this.pending.set(null);
        },
        error: (error: unknown) => {
          const message = older ? this.olderError : this.error;
          message.set(
            error instanceof TimeoutError
              ? 'The request timed out. Please try again.'
              : describeApiError(error),
          );
          this.pending.set(null);
        },
      });
  }

  protected busy(id: number): boolean {
    return this.working().has(id);
  }

  protected act(alert: Alert, action: AlertAction, row: HTMLLIElement): void {
    if (this.busy(alert.id) || alert.status === 'resolved') return;

    // Updating trust and resolving are separate writes. Remember which one
    // succeeded, including across retries that only attempt resolution.
    let saved: AlertTrustLevel | undefined;
    let request: Observable<Alert>;
    const resolve = () => this.api.resolve(alert.id).pipe(timeout(REQUEST_TIMEOUT_MS));
    if (action === 'acknowledge') {
      request = this.api.acknowledge(alert.id).pipe(timeout(REQUEST_TIMEOUT_MS));
    } else if (action === 'resolve') {
      saved = this.failures()[alert.id]?.saved;
      request = resolve();
    } else {
      if (!alert.device) return;
      const deviceId = alert.device.id;
      request = this.devices.update(deviceId, { trust_level: action }).pipe(
        timeout(REQUEST_TIMEOUT_MS),
        switchMap((device) => {
          // The API reads the device again after committing the change.
          if (device?.id !== deviceId || device.trust_level !== action) {
            throw new Error('Unconfirmed device update');
          }
          saved = action;
          return resolve();
        }),
      );
    }

    // The busy button will be disabled. Keep focus in its own row while
    // waiting so a later response can tell if the reader has moved on.
    if (row.matches(':focus-within')) {
      row.querySelector('h2')?.focus({ preventScroll: true });
    }
    this.working.update((set) => new Set(set).add(alert.id));
    this.failures.update((all) =>
      Object.fromEntries(Object.entries(all).filter(([id]) => Number(id) !== alert.id)),
    );
    request.subscribe({
      next: (updated) => {
        this.finish(alert.id);
        // The API reads back after commit. Another session may already
        // have resolved the same alert by the time acknowledgement returns.
        const confirmed =
          updated?.status === 'resolved' ||
          (action === 'acknowledge' && updated?.status === 'acknowledged');
        if (updated?.id !== alert.id || !confirmed) {
          const detail = 'Unexpected alert response. Refresh the list to check its status.';
          this.failures.update((all) => ({ ...all, [alert.id]: { detail, saved } }));
          return;
        }
        if (!this.destroyRef.destroyed) this.applyResult(updated, row);
        this.api.loadStatus().subscribe({ error: () => undefined });
      },
      error: (error: unknown) => {
        this.finish(alert.id);
        let detail =
          error instanceof TimeoutError ? 'The request timed out.' : describeApiError(error);
        if (!saved && (action === 'trusted' || action === 'restricted')) {
          detail =
            'Trust update unconfirmed. Check the device before retrying. No resolution was requested. ' +
            detail;
        }
        this.failures.update((all) => ({ ...all, [alert.id]: { detail, saved } }));
      },
    });
  }

  // Multiple writes can finish before the next render. DOM positions can
  // lag behind the current array, but each surviving heading keeps its ID.
  private heading(item: Alert | undefined): ElementRef<HTMLHeadingElement> | undefined {
    if (!item) return undefined;
    return this.headings().find((ref) => ref.nativeElement.id === 'alert-' + item.id);
  }

  private applyResult(updated: Alert, row: HTMLLIElement): void {
    const rows = this.alerts();
    const index = rows.findIndex((item) => item.id === updated.id);
    if (this.view() === 'active' && index >= 0) {
      if (updated.status === 'resolved') {
        // Move before removing the focused row. Remaining nodes retain
        // their identity because the template tracks each alert by ID.
        if (row.matches(':focus-within')) {
          const target =
            this.heading(rows[index + 1]) ??
            this.heading(rows[index - 1]) ??
            this.more() ??
            this.latest();
          target?.nativeElement.focus();
        }
        this.alerts.set(rows.filter((item) => item.id !== updated.id));
      } else {
        this.alerts.set(rows.map((item) => (item.id === updated.id ? updated : item)));
      }
    }

    // After a view change or Show latest, an older read can cover the
    // just-updated ID. Restart only reads that could reintroduce stale data.
    const pending = this.pending();
    if (pending === 'older') {
      const cursor = this.nextBefore();
      if (cursor !== null && updated.id < cursor) this.read('older', this.more()?.nativeElement);
    } else if (pending === 'refresh' || pending === 'load') this.read(pending);
    else if (!this.history()) this.read('poll');
  }

  private finish(id: number): void {
    this.working.update((set) => {
      const next = new Set(set);
      next.delete(id);
      return next;
    });
  }

  protected title(alert: Alert): string {
    return alert.type === 'device.new' ? 'New device' : alert.type;
  }

  protected details(alert: Alert): string {
    const { payload, device } = alert;
    const parts = [
      device?.vendor ?? payload.vendor ?? 'Unknown manufacturer',
      device?.mac_address ?? payload.mac,
      payload.ip ? `${payload.ip} on ${payload.interface ?? 'the network'}` : undefined,
    ];
    return parts.filter(Boolean).join(' · ');
  }

  protected endsAt(iso: string | null): string {
    return iso ? new Date(iso).toLocaleString() : 'later';
  }
}
