import {
  Component,
  DestroyRef,
  ElementRef,
  InjectionToken,
  afterNextRender,
  inject,
  signal,
} from '@angular/core';
import { RouterLink } from '@angular/router';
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

interface TopologyRenderer {
  mount(
    root: HTMLElement,
    signal: AbortSignal,
    label: (evidence: Observation | undefined) => string,
    subscribe: (update: (observation: ObservationUpdate, devices: Device[] | null) => void) => {
      setPaused(value: boolean): void;
    },
    selectDevice: (id: number | null) => void,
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

  constructor() {
    const host = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
    const lifecycle = new AbortController();
    const observations = inject(ObservationsService);
    const inventory = inject(DevicesService);
    const paused = new BehaviorSubject(false);
    const loadGraph = inject(LOAD_TOPOLOGY);
    inject(DestroyRef).onDestroy(() => lifecycle.abort());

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
