import {
  Component,
  DestroyRef,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  effect,
  inject,
  signal,
  untracked,
  viewChild,
  viewChildren,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { BehaviorSubject, Subject, catchError, forkJoin, map, merge, of, switchMap } from 'rxjs';

import { describeApiError } from '../../core/api-error';
import { DEVICE_POLL_MS, DevicesService } from '../../core/devices.service';
import { DEVICE_TYPES, DEVICE_TYPE_LABELS, Device, TRUST_LEVELS } from '../../core/device.models';
import { Group } from '../../core/group.models';
import {
  Observation,
  ObservationState,
  ObservationSnapshot,
  ObservationsService,
  evidenceLabel,
} from '../../core/observations.service';
import { poll } from '../../core/poll';
import { downloadText } from '../../shared/download';
import { StatusIndicator } from '../../shared/status-indicator';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import {
  DeviceFilter,
  Facet,
  NO_FILTER,
  SortDirection,
  SortKey,
  appliedFilters,
  filterDevices,
  inventoryFacets,
  inventoryQuery,
  sortDevices,
} from './device-filter';
import { DeviceSummary } from './device-summary';
import { inventoryExport } from './inventory-export';

const timeFormat = new Intl.DateTimeFormat('en-GB', { timeStyle: 'medium' });

/**
 * All devices, filtered and sorted in the browser, refreshed every
 * `DEVICE_POLL_MS`. A failed refresh keeps the last known list on screen.
 */
@Component({
  selector: 'app-device-list',
  imports: [RouterLink, StatusIndicator, TimeAgoPipe, DeviceSummary],
  template: `
    <section class="page">
      <header class="page-head">
        <div>
          <h1>Devices</h1>
          <p class="page-description">
            Review your inventory and see what the Argowei server observes.
          </p>
        </div>
      </header>

      @if (devices().length) {
        <div class="observation-bar">
          <div class="observation-source">
            <span class="feed-pill" [attr.data-state]="feedNotice() ? 'partial' : feedState()">{{
              feedNotice() ? 'Partial' : feedLabel()
            }}</span>
            <span class="observation-context" role="status">
              {{
                feedNotice() ??
                  (feedState() === 'unconfigured'
                    ? 'Configure a discovery interface to see live evidence.'
                    : 'Server neighbor cache and TCP sessions')
              }}
            </span>
            @if (liveTime(); as time) {
              <time [attr.datetime]="liveSnapshot()?.checkedAt">{{ time }}</time>
            }
          </div>
          <button
            type="button"
            class="secondary"
            [disabled]="feedState() === 'unconfigured'"
            (click)="toggleLive()"
          >
            {{ feedState() === 'paused' ? 'Resume live' : 'Pause live' }}
          </button>
        </div>
        <app-device-summary
          [devices]="devices()"
          [filter]="filter()"
          (apply)="applyFilter($event)"
        />
      }

      <form class="filters" role="search" (submit)="$event.preventDefault()">
        <div class="field grow">
          <label for="search">Search</label>
          <input
            #search
            id="search"
            type="search"
            placeholder="Name, MAC, IP, vendor, group"
            [value]="filter().query"
            (input)="setQuery($event)"
          />
        </div>
        <button
          type="button"
          #filterToggle
          class="secondary filter-toggle"
          [attr.aria-expanded]="filtersOpen()"
          aria-controls="inventory-filters"
          (click)="filtersOpen.set(!filtersOpen())"
        >
          Filters
          @if (activeFilters().length; as count) {
            ({{ count }})
          }
        </button>
        <div id="inventory-filters" class="filter-options" [class.revealed]="filtersOpen()">
          <div class="field">
            <label for="status">Recorded status</label>
            <select id="status" (change)="setStatus($event)">
              <option value="all" [selected]="filter().status === 'all'">All</option>
              <option value="online" [selected]="filter().status === 'online'">Online</option>
              <option value="offline" [selected]="filter().status === 'offline'">Offline</option>
            </select>
          </div>
          <div class="field">
            <label for="trust">Trust</label>
            <select id="trust" (change)="setTrust($event)">
              <option value="all" [selected]="filter().trust === 'all'">All</option>
              <option value="review" [selected]="filter().trust === 'review'">Needs review</option>
              @for (level of trustLevels; track level) {
                <option [value]="level" [selected]="filter().trust === level">{{ level }}</option>
              }
            </select>
          </div>
          <div class="field">
            <label for="type">Type</label>
            <select id="type" (change)="setType($event)">
              <option value="all" [selected]="filter().type === 'all'">All</option>
              @for (type of deviceTypes; track type) {
                <option [value]="type" [selected]="filter().type === type">
                  {{ typeLabels[type] }}
                </option>
              }
            </select>
          </div>
          <div class="field">
            <label for="group">Group</label>
            <select id="group" (change)="setGroup($event)">
              <option value="all" [selected]="filter().group === 'all'">All</option>
              @for (group of groups(); track group.id) {
                <option [value]="group.id" [selected]="filter().group === group.id">
                  {{ group.name }}
                </option>
              }
            </select>
          </div>
        </div>
      </form>

      @if (activeFilters().length) {
        <div class="applied-filters" role="group" aria-label="Applied filters">
          @for (item of activeFilters(); track item.key) {
            <button
              #chip
              type="button"
              class="filter-chip"
              (click)="removeFilter(item.key, $index)"
            >
              <span class="visually-hidden">Remove filter</span>
              <span class="filter-label">{{ item.label }}</span>
              <span class="filter-value">{{ item.value }}</span>
              <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
                <path
                  d="M4 4l8 8m0-8-8 8"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                />
              </svg>
            </button>
          }
          @if (activeFilters().length > 1 && shown().length) {
            <button type="button" class="secondary clear-all" (click)="clearFilters()">
              Clear all
            </button>
          }
        </div>
      }

      @if (error() && devices().length) {
        <p class="banner warn" role="alert">
          Could not refresh: {{ error() }} Showing the last known data.
        </p>
      }
      @if (loading()) {
        <p class="state" role="status">Loading devices…</p>
      } @else if (error() && !devices().length) {
        <div class="state" role="alert">
          <p>Could not load devices. {{ error() }}</p>
          <button type="button" (click)="reload()">Retry</button>
        </div>
      } @else if (!devices().length) {
        <div class="state">
          <p><strong>No devices yet.</strong></p>
          <p class="muted">
            Devices appear once discovery has scanned the network. Set
            <code>ARGOWEI_DISCOVERY_INTERFACES</code> and give the API permission to open raw
            sockets.
          </p>
        </div>
      } @else if (!shown().length) {
        <div class="state" role="status">
          @if (!error() && reviewOnly()) {
            <p><strong>No devices need review.</strong></p>
            <p class="muted">No device in the latest inventory has unknown or suspicious trust.</p>
          } @else {
            <p>No device matches these filters.</p>
          }
          <button type="button" class="secondary" (click)="clearFilters()">Clear filters</button>
        </div>
      } @else {
        <div class="table-wrap">
          <div class="inventory-heading">
            <h2>Inventory</h2>
            <div class="inventory-actions">
              <span aria-live="polite">{{ shown().length }} of {{ devices().length }} devices</span>
              <button
                type="button"
                class="secondary export"
                title="Download the displayed devices, including IP and MAC addresses"
                (click)="download()"
              >
                Export JSON
              </button>
            </div>
          </div>
          <table>
            <thead>
              <tr>
                @for (column of columns; track column.key) {
                  <th scope="col" [class]="column.class" [attr.aria-sort]="ariaSort(column.key)">
                    <button type="button" class="sort" (click)="sortBy(column.key)">
                      {{ column.label }}<span aria-hidden="true">{{ arrow(column.key) }}</span>
                    </button>
                  </th>
                  @if (column.key === 'name') {
                    <th scope="col">Live observation</th>
                  }
                }
                <th scope="col" class="col-ip">Address</th>
              </tr>
            </thead>
            <tbody>
              @for (device of shown(); track device.id) {
                <tr>
                  <th scope="row" class="name">
                    <a
                      #profileLink
                      [routerLink]="['/devices', device.id]"
                      [queryParams]="profileQuery()"
                      >{{ device.display_name }}</a
                    >
                    <span class="sub">{{ subtitle(device) }}</span>
                  </th>
                  <td class="col-live">
                    @let observation = liveDevices().get(device.id);
                    <span
                      [class.live-positive]="
                        observation?.tcpSessions || observation?.states?.includes('REACHABLE')
                      "
                      [class.live-conflict]="observation?.mappingChanged"
                    >
                      {{ observationLabel(observation) }}
                    </span>
                  </td>
                  <td class="recorded-status">
                    <app-status-indicator [online]="device.is_online" />
                  </td>
                  <td class="col-type">
                    <span>{{ typeLabels[device.device_type] }}</span>
                    @if (device.type_source === 'manual') {
                      <span class="sub">Manual</span>
                    } @else if (device.device_type !== 'unknown') {
                      <span class="sub" title="Rule-based score out of 100">
                        Inferred · {{ device.inferred.confidence }}/100
                      </span>
                    } @else {
                      <span class="sub">Insufficient evidence</span>
                    }
                  </td>
                  <td>
                    <span class="pill" [class]="'trust-' + device.trust_level">{{
                      device.trust_level
                    }}</span>
                  </td>
                  <td class="col-group">{{ device.group.name }}</td>
                  <td class="col-seen" [title]="device.last_seen">
                    {{ device.last_seen | timeAgo }}
                  </td>
                  <td class="col-ip">
                    <code>
                      @for (part of addressParts(device); track $index) {
                        @if (!$first) {
                          <wbr />
                        }
                        <span>{{ part }}</span>
                      }
                    </code>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </section>
  `,
  styles: `
    .page-head {
      display: flex;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 1rem;
    }
    .page-description {
      margin: 0.4rem 0 0;
      color: var(--muted);
    }
    .observation-bar,
    .inventory-heading {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.55rem 1rem;
    }
    .observation-bar {
      margin-top: 1.2rem;
      padding: 0.55rem 0.85rem;
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--bg-card);
    }
    .observation-source {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.35rem 0.7rem;
      font-size: 0.79rem;
      color: var(--muted);
    }
    .feed-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
      color: var(--muted);
    }
    .feed-pill::before {
      content: '';
      width: 0.44rem;
      height: 0.44rem;
      border-radius: 50%;
      background: currentColor;
    }
    .feed-pill[data-state='live'],
    .live-positive {
      color: var(--live);
    }
    .feed-pill[data-state='offline'],
    .feed-pill[data-state='partial'],
    .live-conflict {
      color: var(--warn);
    }
    th.name,
    .col-group,
    .col-ip {
      overflow-wrap: anywhere;
      white-space: normal;
    }
    .col-live,
    .sub {
      font-size: 0.8rem;
      color: var(--muted);
      white-space: normal;
    }
    .inventory-heading {
      padding: 0.7rem 0.9rem;
      border-bottom: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.8rem;
    }
    .inventory-actions {
      display: flex;
      gap: 0.55rem;
      align-items: center;
      flex-wrap: wrap;
    }
    .inventory-heading h2 {
      margin: 0;
      color: var(--text);
      font-size: 0.95rem;
    }
    .page-head h1 {
      margin: 0;
      font-size: clamp(1.65rem, 2.4vw, 2rem);
    }
    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 0.8rem;
      margin: 1rem 0;
      align-items: end;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 0.3rem;
      min-width: 7rem;
    }
    .field.grow {
      flex: 1 1 14rem;
    }
    .field:not(.grow) {
      max-width: 11rem;
    }
    .field label {
      margin: 0;
    }
    select {
      padding: 0.66rem 0.55rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: var(--bg-input);
      color: inherit;
      font: inherit;
    }
    .table-wrap {
      container: inventory / inline-size;
      overflow-x: auto;
      border: 1px solid var(--border);
    }
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th,
    td {
      padding: 0.7rem clamp(0.4rem, 3cqi - 1.35rem, 0.9rem);
      text-align: left;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    tbody tr:last-child > * {
      border-bottom: 0;
    }
    tbody tr:has(a:focus-visible) {
      background: var(--accent-surface);
      box-shadow: inset 3px 0 var(--accent);
    }
    thead th {
      font-size: 0.8rem;
      color: var(--muted);
      font-weight: 600;
    }
    button.sort {
      margin: 0;
      padding: 0;
      border: 0;
      background: none;
      color: inherit;
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }
    button.sort span {
      margin-left: 0.3rem;
    }
    th.name {
      font-weight: 400;
    }
    th.name a {
      color: var(--text);
      font-weight: 650;
      text-decoration: none;
      scroll-margin-block: 5rem;
    }
    th.name a:hover {
      color: var(--accent);
    }
    .sub {
      display: block;
      margin-top: 0.25rem;
    }
    code {
      font-size: 0.85em;
    }
    /* Keep short labels and a full IPv4 address intact as the sidebar changes width. */
    @container inventory (width > 56.25rem) {
      th.name {
        min-width: 8rem;
      }
      td.col-group {
        min-width: 7.25rem;
      }
      .col-ip code {
        display: block;
        min-width: 15ch;
      }
    }
    /* Each device becomes a card and the column headers become sort controls. */
    @container inventory (width <= 56.25rem) {
      table,
      tbody,
      thead {
        display: block;
      }
      thead tr {
        display: flex;
        flex-wrap: wrap;
        gap: 0.4rem;
        padding: 0.7rem 0.9rem;
        border-bottom: 1px solid var(--border);
      }
      thead th {
        display: block;
        padding: 0;
        border: 0;
      }
      thead th:not(:has(button.sort)) {
        display: none;
      }
      thead th button.sort {
        padding: 0.28rem 0.65rem;
        border: 1px solid var(--line);
        border-radius: 1rem;
        background: var(--bg-card);
        min-height: 36px;
        font-size: 0.75rem;
      }
      thead th[aria-sort='ascending'] button.sort,
      thead th[aria-sort='descending'] button.sort {
        border-color: var(--accent-border);
        background: var(--accent-surface);
        color: var(--text);
      }
      tbody tr {
        display: grid;
        grid-template-columns: minmax(0, 1fr) auto;
        gap: 0.45rem 1rem;
        padding: 0.9rem;
        border-bottom: 1px solid var(--border);
      }
      tbody tr:last-child {
        border-bottom: 0;
      }
      tbody tr > * {
        display: block;
        padding: 0;
        border: 0;
        min-width: 0;
        white-space: normal;
      }
      tbody th.name {
        grid-column: 1;
        grid-row: 1;
      }
      tbody .recorded-status {
        grid-column: 2;
        grid-row: 1;
        justify-self: end;
      }
      tbody .col-live {
        grid-column: 1 / -1;
      }
      tbody .col-type {
        grid-column: 1;
      }
      tbody td:has(.pill) {
        grid-column: 2;
        justify-self: end;
        align-self: start;
      }
      tbody .col-group,
      tbody .col-seen {
        font-size: 0.8rem;
        color: var(--muted);
      }
      tbody .col-group::before {
        content: 'Group · ';
      }
      tbody .col-seen {
        grid-column: 2;
        justify-self: end;
      }
      tbody .col-seen::before {
        content: 'Seen ';
      }
      tbody .col-ip {
        grid-column: 1 / -1;
        color: var(--muted);
      }
    }
  `,
})
export class DeviceList {
  private readonly api = inject(DevicesService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);
  private readonly pollMs = inject(DEVICE_POLL_MS);

  protected readonly trustLevels = TRUST_LEVELS;
  protected readonly deviceTypes = DEVICE_TYPES;
  protected readonly typeLabels = DEVICE_TYPE_LABELS;
  protected readonly columns: { key: SortKey; label: string; class: string }[] = [
    { key: 'name', label: 'Name', class: 'col-name' },
    { key: 'status', label: 'Recorded status', class: 'col-status' },
    { key: 'type', label: 'Type', class: 'col-type' },
    { key: 'trust', label: 'Trust', class: 'col-trust' },
    { key: 'group', label: 'Group', class: 'col-group' },
    { key: 'last_seen', label: 'Last seen', class: 'col-seen' },
  ];

  protected readonly devices = signal<Device[]>([]);
  protected readonly groups = signal<Group[]>([]);
  protected readonly loading = signal(true);
  protected readonly error = signal<string | null>(null);
  protected readonly filter = signal<DeviceFilter>(NO_FILTER);
  protected readonly filtersOpen = signal(false);
  private readonly injector = inject(Injector);
  private readonly profileLinks = viewChildren<ElementRef<HTMLAnchorElement>>('profileLink');
  private readonly chips = viewChildren<ElementRef<HTMLButtonElement>>('chip');
  private readonly search = viewChild.required<ElementRef<HTMLInputElement>>('search');
  private readonly filterToggle = viewChild.required<ElementRef<HTMLButtonElement>>('filterToggle');
  protected readonly activeFilters = computed(() => appliedFilters(this.filter(), this.groups()));
  protected readonly profileQuery = computed(() => inventoryQuery(this.filter()));
  protected readonly reviewOnly = computed(
    () =>
      this.filter().trust === 'review' &&
      this.activeFilters().length === 1 &&
      !this.filter().query.trim(),
  );
  protected readonly sort = signal<{ key: SortKey; direction: SortDirection }>({
    key: 'last_seen',
    direction: 'desc',
  });

  protected readonly shown = computed(() =>
    sortDevices(
      filterDevices(this.devices(), this.filter()),
      this.sort().key,
      this.sort().direction,
    ),
  );

  private readonly observations = inject(ObservationsService);
  private readonly paused = new BehaviorSubject(false);
  protected readonly feedState = signal<ObservationState>('loading');
  protected readonly feedNotice = signal<string | undefined>(undefined);
  protected readonly liveSnapshot = signal<ObservationSnapshot | null>(null);
  protected readonly liveDevices = computed(() => {
    const devices = new Map<number, Observation>();
    for (const { devices: observed } of this.liveSnapshot()?.interfaces ?? []) {
      for (const [id, evidence] of Object.entries(observed)) devices.set(Number(id), evidence);
    }
    return devices;
  });
  protected readonly feedLabel = computed(
    () =>
      ({
        loading: 'Connecting',
        live: 'Live',
        offline: 'Unavailable',
        paused: 'Paused',
        unconfigured: 'Setup required',
      })[this.feedState()],
  );
  protected readonly liveTime = computed(() => {
    const checkedAt = this.liveSnapshot()?.checkedAt;
    return checkedAt ? timeFormat.format(new Date(checkedAt)) : null;
  });

  private readonly reloads = new Subject<void>();
  private snapshotLoadedAt: string | null = null;

  constructor() {
    effect(() => {
      this.devices();
      untracked(() => this.preserveProfileFocus());
    });
    this.route.queryParamMap.pipe(takeUntilDestroyed()).subscribe((params) => {
      const { status, trust } = inventoryFacets(params);
      this.filter.update((current) => ({ ...current, status, trust }));
    });
    this.observations
      .watch(this.paused)
      .pipe(takeUntilDestroyed())
      .subscribe(({ state, snapshot, notice }) => {
        this.feedState.set(state);
        this.feedNotice.set(notice);
        this.liveSnapshot.set(snapshot);
      });
    // Polls on a timer; "Retry" triggers an immediate load. switchMap drops a
    // slow response when a newer request has started.
    merge(poll(this.pollMs), this.reloads)
      .pipe(
        switchMap(() =>
          forkJoin({
            devices: this.api.list(),
            // Groups only feed the filter; a failure must not hide the devices.
            groups: this.api.groups().pipe(catchError(() => of(this.groups()))),
          }).pipe(
            map((data) => ({ ok: true as const, ...data })),
            catchError((error: unknown) => of({ ok: false as const, error })),
          ),
        ),
        takeUntilDestroyed(inject(DestroyRef)),
      )
      .subscribe((result) => {
        if (result.ok) {
          this.devices.set(result.devices);
          this.groups.set(result.groups);
          this.snapshotLoadedAt = new Date().toISOString();
          this.error.set(null);
        } else {
          // Keep showing the last known devices; the template says so.
          this.error.set(describeApiError(result.error));
        }
        this.loading.set(false);
      });
  }

  protected toggleLive(): void {
    this.paused.next(!this.paused.value);
  }

  protected observationLabel(observation: Observation | undefined): string {
    return this.feedState() === 'live' ? evidenceLabel(observation) : '—';
  }

  protected reload(): void {
    this.loading.set(true);
    this.error.set(null);
    this.reloads.next();
  }

  protected download(): void {
    const devices = this.shown();
    if (this.snapshotLoadedAt === null || this.loading() || devices.length === 0) return;

    const now = new Date().toISOString();
    const data = inventoryExport(devices, {
      snapshot_loaded_at: this.snapshotLoadedAt,
      exported_at: now,
      stale: this.error() !== null,
      filter: this.filter(),
      sort: this.sort(),
    });
    downloadText(`argowei-inventory-${now.slice(0, 10)}.json`, 'application/json', data);
  }

  protected setQuery(event: Event): void {
    this.filter.update((f) => ({ ...f, query: (event.target as HTMLInputElement).value }));
  }

  protected setStatus(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as DeviceFilter['status'];
    this.setFacets({ ...this.filter(), status: value });
  }

  protected setTrust(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as DeviceFilter['trust'];
    this.setFacets({ ...this.filter(), trust: value });
  }

  protected setType(event: Event): void {
    const value = (event.target as HTMLSelectElement).value as DeviceFilter['type'];
    this.filter.update((f) => ({ ...f, type: value }));
  }

  protected setGroup(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    const group = value === 'all' ? value : Number(value);
    this.filter.update((f) => ({ ...f, group }));
  }

  protected removeFilter(key: Facet, index: number): void {
    // The activated button disappears. Keep focus on a surviving filter control.
    const chips = this.chips();
    const neighbor = chips[index + 1] ?? chips[index - 1];
    if (neighbor) neighbor.nativeElement.focus();
    else this.focusFilters();
    this.setFacets({ ...this.filter(), [key]: 'all' });
  }

  // Capture focus just before Angular reconciles the rows. The reader can
  // still tab to a different device after the HTTP response arrives.
  private preserveProfileFocus(): void {
    const active = document.activeElement;
    if (!(active instanceof HTMLAnchorElement)) return;
    const links = this.profileLinks().map((ref) => ref.nativeElement);
    const index = links.indexOf(active);
    if (index < 0) return;

    const bounds = active.getBoundingClientRect();
    const preventScroll = bounds.bottom <= 0 || bounds.top >= window.innerHeight;
    afterNextRender(
      () => {
        if (document.activeElement !== document.body) return;
        // A moved link is connected again. For a removal use the old reading order.
        const target =
          links.slice(index).find((link) => link.isConnected) ??
          links
            .slice(0, index)
            .reverse()
            .find((link) => link.isConnected);
        if (target) target.focus({ preventScroll });
        else this.focusFilters({ preventScroll });
      },
      { injector: this.injector },
    );
  }

  private focusFilters(options?: FocusOptions): void {
    const toggle = this.filterToggle().nativeElement;
    const target = toggle.getClientRects().length ? toggle : this.search().nativeElement;
    target.focus(options);
  }

  protected clearFilters(): void {
    this.focusFilters();
    this.setFacets(NO_FILTER);
  }

  /** Preserve shareable facets across reloads. Free-text searches can contain
   * private names and addresses, so they stay in memory. */
  private setFacets(next: DeviceFilter): void {
    this.filter.set(next);
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: inventoryQuery(next),
      replaceUrl: true,
    });
  }

  /**
   * Apply a summary tile's filter. Clicking the tile that is already active
   * clears it, so a tile toggles the view it describes instead of trapping the
   * list in a filter the tile gives no way back out of.
   */
  protected applyFilter(next: DeviceFilter): void {
    const current = this.filter();
    this.setFacets(
      current.status === next.status && current.trust === next.trust ? NO_FILTER : next,
    );
  }

  protected sortBy(key: SortKey): void {
    this.sort.update((s) =>
      s.key === key
        ? { key, direction: s.direction === 'asc' ? 'desc' : 'asc' }
        : { key, direction: key === 'last_seen' ? 'desc' : 'asc' },
    );
  }

  protected ariaSort(key: SortKey): 'ascending' | 'descending' | 'none' {
    const sort = this.sort();
    if (sort.key !== key) return 'none';
    return sort.direction === 'asc' ? 'ascending' : 'descending';
  }

  protected arrow(key: SortKey): string {
    const sort = this.sort();
    if (sort.key !== key) return '';
    return sort.direction === 'asc' ? '▲' : '▼';
  }

  protected subtitle(device: Device): string {
    if (device.vendor) return device.vendor;
    if (device.locally_administered_mac) return 'Private MAC';
    return device.mac_address;
  }

  /** Allow wrapping after IPv6 separators without inserting characters into copied text. */
  protected addressParts(device: Device): string[] {
    if (!device.addresses.length) return ['—'];
    const latest = device.addresses.reduce((a, b) =>
      Date.parse(b.last_seen) > Date.parse(a.last_seen) ? b : a,
    );
    const extra = device.addresses.length - 1;
    const text = extra ? `${latest.ip_address} +${extra}` : latest.ip_address;
    return text.split(/(?<=:)(?!:)/);
  }
}
