import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, fromEvent, merge, of } from 'rxjs';
import { catchError, filter, map, startWith, switchMap, timeout } from 'rxjs/operators';

import { API_BASE } from './api';
import { poll } from './poll';

export interface Observation {
  lastSeen?: string;
  gateway: boolean;
  mappingChanged: boolean;
  states: string[];
  tcpSessions: number | null;
}

export interface ObservationInterface {
  name: string;
  devices: Record<number, Observation>;
}

export interface ObservationSnapshot {
  checkedAt: string | null;
  /** Older API responses only indicate TCP availability on individual devices. */
  sources?: {
    neighborCache: boolean;
    ipv4DefaultRoutes: boolean;
    ipv6DefaultRoutes: boolean;
    tcpSessions: boolean;
  };
  interfaces: ObservationInterface[];
}

export type ObservationState = 'loading' | 'live' | 'unconfigured' | 'offline' | 'paused';

export interface ObservationUpdate {
  state: ObservationState;
  snapshot: ObservationSnapshot | null;
  notice?: string;
}

const sourceList = new Intl.ListFormat('en');

export function observationUpdate(snapshot: ObservationSnapshot): ObservationUpdate {
  const { checkedAt, sources, interfaces } = snapshot;
  if (!checkedAt || sources?.neighborCache === false) {
    return { snapshot, state: interfaces.length ? 'offline' : 'unconfigured' };
  }

  const missing = [];
  if (sources?.ipv4DefaultRoutes === false) missing.push('IPv4 default routes');
  if (sources?.ipv6DefaultRoutes === false) missing.push('IPv6 default routes');
  const tcpAvailable =
    sources?.tcpSessions ??
    interfaces.every(({ devices }) =>
      Object.values(devices).every((device) => device.tcpSessions !== null),
    );
  if (!tcpAvailable) missing.push('TCP session counts');
  return {
    snapshot,
    state: 'live',
    notice: missing.length ? sourceList.format(missing) + ' unavailable' : undefined,
  };
}

@Injectable({ providedIn: 'root' })
export class ObservationsService {
  private readonly http = inject(HttpClient);

  watch(paused: Observable<boolean>): Observable<ObservationUpdate> {
    return paused.pipe(
      switchMap((isPaused): Observable<ObservationUpdate> => {
        if (isPaused) return of({ state: 'paused', snapshot: null });
        return merge(poll(10_000), fromEvent(document, 'visibilitychange')).pipe(
          filter(() => !document.hidden),
          switchMap(() =>
            this.http.get<ObservationSnapshot>(`${API_BASE}/observations`).pipe(
              timeout(5_000),
              map(observationUpdate),
              catchError(() => of<ObservationUpdate>({ state: 'offline', snapshot: null })),
            ),
          ),
          startWith({ state: 'loading', snapshot: null } satisfies ObservationUpdate),
        );
      }),
    );
  }
}

export function evidenceLabel(row: Observation | undefined): string {
  if (!row) return 'Outside observation scope';
  if (row.mappingChanged) return 'MAC conflict';
  if (row.tcpSessions)
    return row.tcpSessions + (row.tcpSessions === 1 ? ' TCP session' : ' TCP sessions');
  if (row.states.includes('REACHABLE')) return 'Reachable in cache';
  if (row.states.length) return 'Cached · ' + row.states.join(', ');
  return row.tcpSessions === null ? 'No neighbor state' : 'No live evidence';
}
