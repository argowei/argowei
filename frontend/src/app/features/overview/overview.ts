import { DatePipe } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { Component, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import {
  Subject,
  catchError,
  filter,
  forkJoin,
  fromEvent,
  map,
  merge,
  of,
  switchMap,
  timeout,
} from 'rxjs';

import { AlertsService } from '../../core/alerts.service';
import { API_BASE } from '../../core/api';
import { SYNTHETIC_DATA } from '../../core/data-source';
import { DevicesService } from '../../core/devices.service';
import { DiscoveryInterfaceStatus } from '../../core/discovery.models';
import { NO_EVENT_FILTER } from '../../core/event.models';
import { EventsService } from '../../core/events.service';
import { poll } from '../../core/poll';
import { downloadText } from '../../shared/download';
import { Activity, Inventory, Period, activity, inventory, report, timeWindow } from './activity';
import { ActivityPanel } from './activity-panel';
import { InventoryPanel } from './inventory-panel';

const EVENT_LIMIT = 200;

@Component({
  selector: 'app-overview',
  imports: [DatePipe, RouterLink, ActivityPanel, InventoryPanel],
  templateUrl: './overview.html',
  styleUrl: './overview.css',
})
export class Overview {
  private readonly devices = inject(DevicesService);
  private readonly events = inject(EventsService);
  private readonly http = inject(HttpClient);
  private readonly synthetic = inject(SYNTHETIC_DATA);
  protected readonly alertStatus = inject(AlertsService).status;
  protected readonly inventory = signal<Inventory | null>(null);
  protected readonly discovery = signal<DiscoveryInterfaceStatus[] | null>(null);
  protected readonly activity = signal<Activity | null>(null);
  protected readonly period = signal<Period>('24h');
  private readonly refresh = new Subject<void>();
  protected readonly selection = signal<number | null>(null);
  protected readonly lastAttempt = signal<number | null>(null);
  protected readonly loading = signal(true);
  protected readonly unavailable = computed(() => {
    if (this.loading()) return [];
    return [
      !this.inventory() && 'inventory',
      !this.discovery() && 'discovery',
      !this.activity() && 'timeline',
    ].filter(Boolean);
  });

  constructor() {
    // One bounded timeline page per tick. No background requests in hidden tabs
    // and no moving window under a selected interval.
    const automatic = merge(poll(60_000), fromEvent(document, 'visibilitychange')).pipe(
      filter(() => !document.hidden && this.selection() === null),
    );
    merge(automatic, this.refresh)
      .pipe(
        switchMap(() => {
          this.loading.set(true);
          const window = timeWindow(this.period(), Date.now());
          const query = {
            ...NO_EVENT_FILTER,
            from: new Date(window.start).toISOString(),
            to: new Date(window.end).toISOString(),
          };
          return forkJoin({
            devices: this.devices.list().pipe(
              timeout(10_000),
              map((rows) => inventory(rows, Date.now())),
              catchError(() => of(null)),
            ),
            discovery: this.http
              .get<DiscoveryInterfaceStatus[]>(API_BASE + '/discovery/status', { timeout: 10_000 })
              .pipe(catchError(() => of(null))),
            activity: this.events.list(query, null, EVENT_LIMIT).pipe(
              timeout(10_000),
              map((page) => activity(page, window)),
              catchError(() => of(null)),
            ),
          });
        }),
        takeUntilDestroyed(),
      )
      .subscribe((snapshot) => {
        this.inventory.set(snapshot.devices);
        this.discovery.set(snapshot.discovery);
        this.activity.set(snapshot.activity);
        this.lastAttempt.set(Date.now());
        this.loading.set(false);
      });
  }

  protected changePeriod(period: Period): void {
    this.selection.set(null);
    this.period.set(period);
    this.activity.set(null);
    this.refresh.next();
  }

  protected resume(): void {
    this.selection.set(null);
    this.refresh.next();
  }

  protected exportReport(): void {
    const data = this.activity();
    const devices = this.inventory();
    if (!data || !devices || this.loading()) return;
    const date = new Date(data.window.end).toISOString().slice(0, 10);
    downloadText(
      `argowei-${data.window.period}-${date}.md`,
      'text/markdown;charset=utf-8',
      report(data, devices, this.synthetic),
    );
  }
}
