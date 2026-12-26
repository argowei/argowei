import {
  Component,
  DestroyRef,
  ElementRef,
  InjectionToken,
  afterNextRender,
  afterRenderEffect,
  inject,
  signal,
} from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import {
  BehaviorSubject,
  catchError,
  combineLatest,
  filter,
  fromEvent,
  of,
  startWith,
  switchMap,
  takeUntil,
  timeout,
} from 'rxjs';

import { Device } from '../../core/device.models';
import { DevicesService } from '../../core/devices.service';
import {
  Observation,
  ObservationUpdate,
  ObservationsService,
  evidenceLabel,
} from '../../core/observations.service';
import { poll } from '../../core/poll';
import { TopologyHistory, TopologyVisit } from './topology-history';

interface TopologyRenderer {
  mount(
    root: HTMLElement,
    signal: AbortSignal,
    label: (evidence: Observation | undefined) => string,
    subscribe: (update: (observation: ObservationUpdate, devices: Device[] | null) => void) => {
      setPaused(value: boolean): void;
    },
    selectDevice: (id: number | null) => void,
    visit: TopologyVisit,
  ): void;
}

export const LOAD_TOPOLOGY = new InjectionToken<() => Promise<TopologyRenderer>>('LOAD_TOPOLOGY', {
  providedIn: 'root',
  factory: () => () => {
    const source = new URL('topology-graph.js', document.baseURI).href;
    return import(/* @vite-ignore */ source);
  },
});

@Component({
  selector: 'app-topology',
  imports: [RouterLink],
  templateUrl: './topology.html',
})
export class Topology {
  protected readonly selectedId = signal<number | null>(null);
  private readonly visit = inject(TopologyHistory).open();

  protected profileOrigin(id: number | null): string {
    return this.visit.key + '/' + id;
  }

  constructor() {
    const host = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
    const lifecycle = new AbortController();
    const observations = inject(ObservationsService);
    const inventory = inject(DevicesService);
    const paused = new BehaviorSubject(false);
    const loadGraph = inject(LOAD_TOPOLOGY);
    inject(DestroyRef).onDestroy(() => lifecycle.abort());

    // RouterLink.info is transient. Only a return from this visit's profile
    // should restore focus, and only if the user hasn't focused another control.
    const source = inject(Router).currentNavigation()?.previousNavigation?.extras.info;
    const target = this.visit.deviceId;
    if (target != null && source === this.profileOrigin(target)) {
      const restore = afterRenderEffect(() => {
        const selected = this.selectedId();
        if (selected === null) return;
        restore.destroy();
        const focus = document.activeElement;
        if (selected === target && (focus === document.body || focus === host.closest('main'))) {
          host.querySelector<HTMLElement>('#inventory-link')?.focus();
        }
      });
    }

    afterNextRender(() => {
      void loadGraph()
        .then((graph) => {
          if (lifecycle.signal.aborted) return;
          graph.mount(
            host,
            lifecycle.signal,
            evidenceLabel,
            (update) => {
              const devices = poll(10_000).pipe(
                filter(() => !document.hidden),
                switchMap(() =>
                  inventory.list().pipe(
                    timeout(5_000),
                    catchError(() => of(null)),
                  ),
                ),
                startWith(null),
              );
              combineLatest([observations.watch(paused), devices])
                .pipe(takeUntil(fromEvent(lifecycle.signal, 'abort')))
                .subscribe(([observation, devices]) => update(observation, devices));
              return { setPaused: (value) => paused.next(value) };
            },
            (id) => this.selectedId.set(id),
            this.visit,
          );
        })
        .catch(() => {
          if (lifecycle.signal.aborted) return;
          const status = host.querySelector<HTMLElement>('#status');
          if (status) {
            status.hidden = false;
            status.textContent = 'The network graph could not load. Reload the page to try again.';
          }
        });
    });
  }
}
