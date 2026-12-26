import {
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Subscription, TimeoutError, defer, timeout } from 'rxjs';

import { describeApiError } from '../../core/api-error';
import { Device } from '../../core/device.models';
import { DevicesService } from '../../core/devices.service';
import { describeEvent, eventTypeLabel } from '../../core/event-text';
import {
  EventFilter,
  EventTypeInfo,
  NO_EVENT_FILTER,
  SEVERITIES,
  TimelineEvent,
} from '../../core/event.models';
import { EVENT_POLL_MS, EventsService } from '../../core/events.service';
import { poll } from '../../core/poll';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { OfflineEvidence } from './offline-evidence';

type TimelineRead = 'load' | 'older' | 'poll';
const REQUEST_TIMEOUT_MS = 15_000;

/**
 * The newest recorded events first. Each filter selection owns its rows
 * and cursors. Polling prepends events without collapsing older pages.
 */
@Component({
  selector: 'app-event-timeline',
  imports: [RouterLink, TimeAgoPipe, OfflineEvidence],
  template: `
    <section class="page">
      <header class="page-head">
        <h1>Timeline</h1>
        <p class="page-description">
          Everything Argowei recorded about your network, newest first.
        </p>
      </header>

      <form class="filters" role="search" (submit)="$event.preventDefault()">
        <div class="field device">
          <label for="ev-device">Device</label>
          <select id="ev-device" (change)="set('device', $event)">
            <option value="" [selected]="filter().device === ''">All devices</option>
            @if (missingDevice()) {
              <option [value]="filter().device" selected>Device #{{ filter().device }}</option>
            }
            @for (d of devices(); track d.id) {
              <option [value]="d.id" [selected]="filter().device === '' + d.id">
                {{ d.display_name }}
              </option>
            }
          </select>
        </div>
        <div class="field">
          <label for="ev-type">Type</label>
          <select id="ev-type" (change)="set('type', $event)">
            <option value="" [selected]="filter().type === ''">All types</option>
            @for (t of types(); track t.type) {
              <option [value]="t.type" [selected]="filter().type === t.type">
                {{ typeLabel(t.type) }}
              </option>
            }
          </select>
        </div>
        <div class="field">
          <label for="ev-severity">Severity</label>
          <select id="ev-severity" (change)="set('severity', $event)">
            <option value="" [selected]="filter().severity === ''">Any</option>
            @for (s of severities; track s) {
              <option [value]="s" [selected]="filter().severity === s">{{ s }}</option>
            }
          </select>
        </div>
        <div class="field date">
          <label for="ev-from">From</label>
          <input
            id="ev-from"
            type="datetime-local"
            [value]="filter().from"
            (change)="set('from', $event)"
          />
        </div>
        <div class="field date">
          <label for="ev-to">To</label>
          <input
            id="ev-to"
            type="datetime-local"
            [value]="filter().to"
            (change)="set('to', $event)"
          />
        </div>
      </form>

      @if (pending() === 'load') {
        <p class="state" role="status">Loading events…</p>
      } @else if (error() && !events().length) {
        <div class="state" role="alert">
          <p>Could not load the timeline. {{ error() }}</p>
          <button type="button" (click)="load()">Retry</button>
        </div>
      } @else if (!events().length) {
        <div class="state">
          @if (filtered()) {
            <p>No event matches these filters.</p>
            <button type="button" class="secondary" (click)="clearFilters()">Clear filters</button>
          } @else {
            <p><strong>Nothing has happened yet.</strong></p>
            <p class="muted">Events appear here once discovery has scanned the network.</p>
          }
        </div>
      } @else {
        @if (error()) {
          <p class="banner warn" role="alert">
            Could not refresh: {{ error() }} Showing the last known events.
          </p>
        }
        @if (gap()) {
          <p class="banner info" role="status">
            More new events arrived than fit on the page.
            <button type="button" class="secondary" (click)="load()">Show newest</button>
          </p>
        }
        <ol class="events" aria-label="Events, newest first">
          @for (event of events(); track event.id) {
            <li class="event">
              <time [attr.datetime]="event.occurred_at" [title]="event.occurred_at">{{
                event.occurred_at | timeAgo
              }}</time>
              <span class="pill" [class]="'sev-' + event.severity">{{
                typeLabel(event.type)
              }}</span>
              <div class="what">
                @if (event.device; as device) {
                  <a [routerLink]="['/devices', device.id]">{{ device.display_name }}</a>:
                }
                {{ describe(event) }}
                @if (event.type === 'device.offline' && event.schema_version === 1) {
                  <app-offline-evidence [event]="event" />
                }
              </div>
            </li>
          }
        </ol>
        @if (nextBefore() !== null) {
          @if (olderError(); as message) {
            <p class="banner warn" role="alert">Could not load older events. {{ message }}</p>
          }
          <button
            type="button"
            class="secondary more"
            [attr.aria-disabled]="pending() === 'older'"
            (click)="read('older')"
          >
            {{ pending() === 'older' ? 'Loading…' : 'Load older' }}
          </button>
        }
      }
    </section>
  `,
  styles: `
    .page {
      container-type: inline-size;
    }
    .page-head h1 {
      margin: 0;
      font-size: 1.6rem;
    }
    .filters {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr)) repeat(2, minmax(15rem, 1.4fr));
      gap: 0.8rem;
      margin: 1rem 0;
      align-items: end;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      min-width: 0;
    }
    @container (max-width: 62rem) {
      .filters {
        grid-template-columns: repeat(6, minmax(0, 1fr));
      }
      .field {
        grid-column: span 2;
      }
      .date {
        grid-column: span 3;
      }
    }
    @container (max-width: 32rem) {
      .field {
        grid-column: span 3;
      }
      .device,
      .date {
        grid-column: 1 / -1;
      }
    }
    .field label {
      margin: 0;
    }
    select,
    .field input {
      min-width: 0;
      padding: 0.6rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: var(--bg-input);
      color: inherit;
      font: inherit;
    }
    .events {
      list-style: none;
      margin: 0;
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 0.8rem;
      background: var(--bg-card);
    }
    .event {
      display: grid;
      grid-template-columns: 6.5rem 7rem 1fr;
      gap: 0.8rem;
      align-items: baseline;
      padding: 0.7rem 0.9rem;
      border-bottom: 1px solid var(--border);
    }
    .event:last-child {
      border-bottom: 0;
    }
    time {
      color: var(--muted);
      font-size: 0.85rem;
      white-space: nowrap;
    }
    .pill {
      justify-self: start;
    }
    .pill.sev-warning {
      color: var(--warn);
      border-color: var(--warn);
    }
    .pill.sev-critical {
      color: var(--danger);
      border-color: var(--danger);
    }
    .what {
      overflow-wrap: anywhere;
    }
    .banner button {
      margin-left: 0.5rem;
    }
    .more {
      margin-top: 1rem;
    }
    .banner + .more {
      margin-top: 0;
    }
    .more[aria-disabled='true'] {
      color: var(--muted);
      cursor: progress;
    }
    @media (max-width: 640px) {
      button {
        min-height: 44px;
      }
      .event {
        grid-template-columns: auto 1fr;
      }
      .what {
        grid-column: 1 / -1;
      }
    }
  `,
})
export class EventTimeline {
  private readonly api = inject(EventsService);
  private readonly devicesApi = inject(DevicesService);
  private readonly pollMs = inject(EVENT_POLL_MS);
  private readonly destroyRef = inject(DestroyRef);
  private currentRead?: Subscription;

  /** `?device=<id>` from the URL, e.g. the link on a device page. */
  readonly device = input<string | undefined>();

  protected readonly severities = SEVERITIES;
  protected readonly filter = signal<EventFilter>(NO_EVENT_FILTER);
  protected readonly events = signal<TimelineEvent[]>([]);
  protected readonly nextBefore = signal<string | null>(null);
  protected readonly pending = signal<TimelineRead | null>('load');
  protected readonly error = signal<string | null>(null);
  protected readonly olderError = signal<string | null>(null);
  /** More news arrived than one poll returns: offer a reload instead. */
  protected readonly gap = signal(false);
  protected readonly devices = signal<Device[]>([]);
  protected readonly missingDevice = computed(() => {
    const id = this.filter().device;
    return id !== '' && !this.devices().some((device) => String(device.id) === id);
  });
  protected readonly types = signal<EventTypeInfo[]>([]);

  constructor() {
    // The filter options are a convenience: without them the list still works.
    this.devicesApi
      .list()
      .pipe(takeUntilDestroyed())
      .subscribe({ next: (d) => this.devices.set(d), error: () => undefined });
    this.api
      .types()
      .pipe(takeUntilDestroyed())
      .subscribe({ next: (t) => this.types.set(t), error: () => undefined });

    effect(() => {
      const device = this.device() ?? '';
      untracked(() => this.load({ ...NO_EVENT_FILTER, device }));
    });

    poll(this.pollMs, { immediate: false })
      .pipe(takeUntilDestroyed())
      .subscribe(() => {
        if (!this.pending() && !this.gap()) this.read('poll');
      });
  }

  protected filtered(): boolean {
    return Object.values(this.filter()).some((value) => value !== '');
  }

  protected set(key: keyof EventFilter, event: Event): void {
    const value = (event.target as HTMLInputElement | HTMLSelectElement).value;
    this.load({ ...this.filter(), [key]: value });
  }

  protected clearFilters(): void {
    this.load(NO_EVENT_FILTER);
  }

  /** Only a refresh of the same selection may fall back to the visible history. */
  protected load(filter?: EventFilter): void {
    if (filter) {
      this.filter.set(filter);
      this.events.set([]);
      this.nextBefore.set(null);
      this.gap.set(false);
      this.olderError.set(null);
    }
    this.error.set(null);
    this.read('load');
  }

  /** A user request supersedes a poll. A poll never interrupts a user request. */
  protected read(kind: TimelineRead): void {
    const before = kind === 'older' ? this.nextBefore() : null;
    if (kind === 'older' && (before === null || this.pending() === 'older')) return;
    const after = kind === 'poll' ? this.events()[0]?.cursor : undefined;
    const position = before !== null ? { before } : after ? { after } : null;

    this.currentRead?.unsubscribe();
    this.pending.set(kind);
    this.currentRead = defer(() => this.api.list(this.filter(), position))
      .pipe(timeout(REQUEST_TIMEOUT_MS), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (page) => {
          if (kind === 'older') {
            this.events.update((current) => [...current, ...page.items]);
            this.nextBefore.set(page.next_before);
            this.olderError.set(null);
          } else {
            this.error.set(null);
            if (!after) {
              this.events.set(page.items);
              this.nextBefore.set(page.next_before);
              this.olderError.set(null);
              this.gap.set(false);
            } else if (page.truncated) {
              this.gap.set(true);
            } else if (page.items.length) {
              this.events.update((current) => [...page.items, ...current]);
            }
          }
          this.pending.set(null);
        },
        error: (error: unknown) => {
          const message = kind === 'older' ? this.olderError : this.error;
          message.set(
            error instanceof TimeoutError
              ? 'The request timed out. Please try again.'
              : describeApiError(error),
          );
          this.pending.set(null);
        },
      });
  }

  protected typeLabel(type: string): string {
    return eventTypeLabel(type);
  }

  protected describe(event: TimelineEvent): string {
    return describeEvent(event);
  }
}
