import { Component, computed, input, output } from '@angular/core';

import { Device } from '../../core/device.models';
import { DeviceFilter, NO_FILTER, isFiltering } from './device-filter';

import { countDevices } from './device-counts';

/**
 * Counts for the current inventory, above the device table.
 *
 * Each filterable tile is a button that applies the filter it describes, so the answer to
 * "what should I look at?" is one click away rather than a dropdown hunt. The
 * tile matching the active filter is marked pressed, which also makes the
 * current view visible when a filter is set from elsewhere.
 */
@Component({
  selector: 'app-device-summary',
  template: `
    <h2 class="visually-hidden">Inventory summary</h2>
    <ul class="tiles">
      @for (tile of tiles(); track tile.key) {
        <li>
          @if (tile.filter; as target) {
            <button
              type="button"
              class="tile"
              [class]="tile.tone"
              [class.active]="tile.active"
              [attr.aria-pressed]="tile.active"
              (click)="apply.emit(target)"
            >
              <span class="value">{{ tile.value }}</span>
              <span class="label">{{ tile.label }}</span>
            </button>
          } @else {
            <!-- No filter expresses this count, so it stays a plain readout
                 rather than a button that would do nothing when clicked. -->
            <p class="tile readout" [class]="tile.tone">
              <span class="value">{{ tile.value }}</span>
              <span class="label">{{ tile.label }}</span>
            </p>
          }
        </li>
      }
    </ul>
  `,
  styles: `
    .tiles {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(8.5rem, 1fr));
      gap: 0.7rem;
      margin: 1rem 0 0;
      padding: 0;
      list-style: none;
    }
    .tile {
      display: flex;
      flex-direction: column;
      gap: 0.15rem;
      width: 100%;
      height: 100%;
      margin: 0;
      padding: 0.8rem 0.9rem;
      border: 1px solid var(--border);
      border-radius: var(--radius);
      background: var(--bg-card);
      box-shadow: var(--shadow);
      transition:
        border-color 0.15s,
        background 0.15s;
      color: inherit;
      font-weight: 400;
      text-align: left;
      cursor: pointer;
    }
    .tile:hover:not(.readout) {
      border-color: var(--line-strong);
      background: var(--bg-raised);
    }
    .tile.readout {
      cursor: default;
    }
    .tile.active {
      border-color: var(--accent-border);
      background: var(--accent-surface);
    }
    .value {
      font-size: 1.5rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      line-height: 1.1;
    }
    .label {
      color: var(--muted);
      font-size: 0.8125rem;
    }
    /* A tile only takes an accent colour when its count is worth attention. */
    .tile.good .value {
      color: var(--live);
    }
    .tile.warn .value {
      color: var(--warn);
    }
    @media (max-width: 580px) {
      .tiles {
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 0.45rem;
      }
      .tile {
        padding: 0.55rem 0.6rem;
      }
      .tiles li:last-child {
        grid-column: span 2;
      }
      .value {
        font-size: 1.22rem;
      }
      .label {
        font-size: 0.73rem;
        line-height: 1.25;
      }
    }
  `,
})
export class DeviceSummary {
  readonly devices = input.required<Device[]>();
  readonly filter = input.required<DeviceFilter>();
  /** Emits the filter the clicked tile stands for. */
  readonly apply = output<DeviceFilter>();

  private readonly counts = computed(() => countDevices(this.devices(), Date.now()));

  protected readonly tiles = computed(() => {
    const counts = this.counts();
    const filter = this.filter();
    return [
      {
        key: 'total',
        label: counts.total === 1 ? 'Device' : 'Devices',
        value: counts.total,
        tone: '',
        filter: NO_FILTER,
        active: !isFiltering(filter),
      },
      {
        key: 'online',
        label: 'Recorded online',
        value: counts.online,
        tone: counts.online ? 'good' : '',
        filter: { ...NO_FILTER, status: 'online' as const },
        active: filter.status === 'online',
      },
      {
        key: 'offline',
        label: 'Recorded offline',
        value: counts.offline,
        tone: '',
        filter: { ...NO_FILTER, status: 'offline' as const },
        active: filter.status === 'offline',
      },
      {
        key: 'new',
        label: 'New in 24 h',
        value: counts.recentlyAdded,
        tone: counts.recentlyAdded ? 'warn' : '',
        filter: null,
        active: false,
      },
      {
        key: 'review',
        label: 'Unknown or suspicious',
        value: counts.needsReview,
        tone: counts.needsReview ? 'warn' : '',
        filter: { ...NO_FILTER, trust: 'review' as const },
        active: filter.trust === 'review',
      },
    ];
  });
}
