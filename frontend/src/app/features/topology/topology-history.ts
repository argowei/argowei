import { Location } from '@angular/common';
import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';

import { AuthService, Session } from '../../core/auth.service';

const MAX_VISITS = 8;

/** A position in the graph, never a copy of the inventory or live evidence. */
export interface TopologyVisit {
  readonly key: string;
  interfaceName?: string;
  search?: string;
  deviceId?: number | null;
}

function newVisit(): TopologyVisit {
  // Angular navigation IDs restart after a reload while old entries can survive.
  return { key: crypto.getRandomValues(new Uint32Array(4)).join('-') };
}

@Injectable({ providedIn: 'root' })
export class TopologyHistory {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly location = inject(Location);
  private readonly visits = new WeakMap<Session, Map<string, TopologyVisit>>();

  open(): TopologyVisit {
    const session = this.auth.session();
    const navigation = this.router.currentNavigation();
    if (session?.kind !== 'authenticated' || !navigation) return newVisit();

    const entries = this.visits.get(session) ?? new Map<string, TopologyVisit>();
    this.visits.set(session, entries);
    const key =
      navigation.trigger === 'popstate' ? navigation.extras.state?.['topologyVisit'] : null;
    const restored = typeof key === 'string' ? entries.get(key) : undefined;
    const visit = restored ?? newVisit();
    if (!restored) {
      // Only the opaque key goes into history. Preserve Angular's own entry state.
      this.location.replaceState(this.location.path(true), '', {
        ...(this.location.getState() as object),
        topologyVisit: visit.key,
      });
    }
    entries.delete(visit.key);
    entries.set(visit.key, visit);
    if (entries.size > MAX_VISITS) entries.delete(entries.keys().next().value!);
    return visit;
  }
}
