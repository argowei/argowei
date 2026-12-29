import { DestroyRef, Injectable, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Subscription, timeout } from 'rxjs';
import { NO_EVENT_FILTER, TimelineEvent } from '../../core/event.models';
import { EventsService } from '../../core/events.service';
import { Checkpoint, ReviewStore } from './review-store';

function same(a: Checkpoint | null, b: Checkpoint | null): boolean {
  return a?.cursor === b?.cursor && a?.at === b?.at;
}

/** Keep every change, including multiple warnings for the same device. Only
 * omit an informational scan summary when its specific changes are visible. */
function changes(items: TimelineEvent[]): TimelineEvent[] {
  const scans = new Set<number>();
  for (const event of items) {
    const id = event.payload?.['scan_id'];
    if (
      typeof id === 'number' &&
      ['port.opened', 'port.closed', 'service.changed'].includes(event.type)
    ) {
      scans.add(id);
    }
  }
  return items.filter((event) => {
    const id = event.payload?.['scan_id'];
    return (
      event.type !== 'scan.completed' ||
      event.severity !== 'info' ||
      typeof id !== 'number' ||
      !scans.has(id)
    );
  });
}

@Injectable()
export class ChangeReview {
  private readonly store = inject(ReviewStore);
  private readonly feed = inject(EventsService);
  private readonly destroyRef = inject(DestroyRef);
  private request?: Subscription;
  private paging = false;
  private readonly items = signal<TimelineEvent[]>([]);
  private readonly previous = signal<Checkpoint | null | undefined>(undefined);

  readonly checkpoint = signal<Checkpoint | null>(null);
  readonly events = computed(() => changes(this.items()));
  readonly devices = computed(
    () => new Set(this.events().flatMap((e) => (e.device ? [e.device.id] : []))).size,
  );
  readonly canUndo = computed(() => this.previous() !== undefined);
  readonly pending = signal(false);
  readonly error = signal('');
  readonly missing = signal(false);
  readonly more = signal<string | null>(null);

  pause(): void {
    this.clearPageState();
    this.items.set([]);
  }

  sync(): void {
    // Keep a multi-page review stable while the chart continues to roll.
    if (!this.paging && !this.pending()) this.refresh();
  }

  // A continuation cursor and recovery actions belong to the loaded page.
  // Neither can be reused while the chart is resuming after a selection.
  private clearPageState(): void {
    this.request?.unsubscribe();
    this.request = undefined;
    this.paging = false;
    this.missing.set(false);
    this.pending.set(false);
    this.error.set('');
    this.more.set(null);
  }

  refresh(): void {
    this.clearPageState();
    try {
      const current = this.store.read();
      if (!same(current, this.checkpoint())) {
        this.previous.set(undefined);
        this.items.set([]);
      }
      this.checkpoint.set(current);
    } catch {
      this.error.set('Browser storage unavailable. Reviews cannot be saved.');
      return;
    }
    this.load();
  }

  load(before: string | null = null): void {
    if (this.pending() || before !== this.more()) return;
    const checkpoint = this.checkpoint();
    const position = before ? { before } : checkpoint ? { after: checkpoint.cursor } : null;
    this.error.set('');
    this.pending.set(true);
    // The first review establishes a baseline from the latest five records.
    // Once set, page all the way back to that position before allowing a mark.
    this.request = this.feed
      .list(NO_EVENT_FILTER, position, checkpoint ? 200 : 5)
      .pipe(timeout(10_000), takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (page) => {
          const end = page.items.findIndex((event) => event.cursor === checkpoint?.cursor);
          const rows = end < 0 ? page.items : page.items.slice(0, end);
          if (before && end < 0 && !page.next_before) {
            this.missing.set(true);
            this.error.set('Previous review no longer found in the timeline.');
            this.pending.set(false);
            return;
          }
          this.items.update((items) => (before ? [...items, ...rows] : rows));
          // A truncated 'after' page has no next_before. Its oldest cursor
          // anchors subsequent pages even as newer records arrive.
          const older = page.truncated ? page.items.at(-1)?.cursor : page.next_before;
          this.more.set(checkpoint && end < 0 ? (older ?? null) : null);
          this.paging = !!before || !!this.more();
          this.pending.set(false);
        },
        error: (error) => {
          this.pending.set(false);
          this.missing.set(!!checkpoint && !before && error.status === 400);
          this.error.set(this.missing() ? 'Invalid review position.' : 'Could not load changes.');
        },
      });
  }

  mark(): void {
    const head = this.items()[0];
    if (!head || this.pending() || this.error() || this.more()) return;
    this.save({ cursor: head.cursor, at: new Date().toISOString() }, this.checkpoint());
  }

  undo(): void {
    const previous = this.previous();
    if (previous !== undefined && !this.pending()) this.save(previous, undefined);
  }

  reset(): void {
    if (this.missing()) this.save(null, undefined);
  }

  private save(next: Checkpoint | null, previous: Checkpoint | null | undefined): void {
    try {
      // Avoid replacing a newer decision made in another tab.
      if (!same(this.store.read(), this.checkpoint())) {
        this.missing.set(false);
        this.more.set(null);
        this.error.set('Review changed in another tab. Refresh to see it.');
        return;
      }
      this.store.write(next);
    } catch {
      this.error.set('Could not save this review in browser storage.');
      return;
    }
    this.previous.set(previous);
    this.items.set([]);
    this.checkpoint.set(next);
    this.refresh();
  }
}
