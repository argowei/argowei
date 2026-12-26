import { Injectable, inject } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationStart, Router } from '@angular/router';
import { filter, map } from 'rxjs';

import { AuthService, Session } from '../../core/auth.service';

const MAX_VISITS = 8;

/** A position in the graph, never a copy of the inventory or live evidence. */
export interface TopologyVisit {
  interfaceName?: string;
  search?: string;
  deviceId?: number | null;
  readonly profileLink: object;
}

@Injectable({ providedIn: 'root' })
export class TopologyHistory {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  // Searches may contain addresses. Keep them out of URLs and serialized history.
  private readonly visits = new WeakMap<Session, Map<number, TopologyVisit>>();
  private readonly restoredId = toSignal(
    this.router.events.pipe(
      filter((event) => event instanceof NavigationStart),
      map((event) =>
        event.navigationTrigger === 'popstate' ? event.restoredState?.navigationId : undefined,
      ),
    ),
  );

  open(): TopologyVisit {
    const session = this.auth.session();
    const navigation = this.router.currentNavigation();
    if (session?.kind !== 'authenticated' || !navigation) return { profileLink: {} };

    const entries = this.visits.get(session) ?? new Map<number, TopologyVisit>();
    this.visits.set(session, entries);
    const previous = this.restoredId();
    const restored = previous === undefined ? undefined : entries.get(previous);
    const visit = restored ?? { profileLink: {} };
    // Angular assigns a fresh ID even when traversing the same history entry.
    if (previous !== undefined) entries.delete(previous);
    entries.set(navigation.id, visit);
    if (entries.size > MAX_VISITS) entries.delete(entries.keys().next().value!);
    return visit;
  }
}
