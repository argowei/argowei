import {
  Component,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { Observable, Subject, forkJoin, take, takeUntil, tap } from 'rxjs';

import { describeApiError } from '../../core/api-error';
import { AuthService } from '../../core/auth.service';
import { DevicesService } from '../../core/devices.service';
import {
  DEVICE_TYPES,
  DEVICE_TYPE_LABELS,
  Device,
  DevicePatch,
  DeviceType,
  NAME_SOURCE_LABELS,
  TRUST_LEVELS,
  TrustLevel,
} from '../../core/device.models';
import { Group } from '../../core/group.models';
import { StatusIndicator } from '../../shared/status-indicator';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { AddressTable } from './address-table';
import { DeviceChanges } from './device-changes';
import { inventoryFacets, inventoryQuery } from './device-filter';
import { DeviceRiskPanel } from './device-risk-panel';
import { DeviceScans } from './device-scans';
import { NameSources } from './name-sources';
import { TypeEvidence } from './type-evidence';

const EMPTY_FORM: FormState = { label: '', group: 0, trust: 'unknown', type: null, notes: '' };

const FIELD_NAMES: Record<keyof DevicePatch, string> = {
  label: 'Label',
  group_id: 'Group',
  type_override: 'Device type',
  trust_level: 'Trust level',
  notes: 'Notes',
};

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'scans', label: 'Scans' },
  { id: 'risk', label: 'Risk' },
] as const;
type Tab = (typeof TABS)[number]['id'];

/**
 * One device: the user's edits (label, group, type, trust, notes) on the
 * left, what discovery knows about it on the right. Saving sends only the
 * fields that changed.
 */
@Component({
  selector: 'app-device-detail',
  imports: [
    FormsModule,
    RouterLink,
    StatusIndicator,
    TimeAgoPipe,
    TypeEvidence,
    AddressTable,
    NameSources,
    DeviceChanges,
    DeviceScans,
    DeviceRiskPanel,
  ],
  template: `
    <section class="page">
      <p>
        <a routerLink="/devices" [queryParams]="backQuery()">← {{ backLabel() }}</a>
      </p>

      @if (!signedIn()) {
        <p class="state" role="status">Session ended. <a href="/login">Sign in</a></p>
      } @else if (loading()) {
        <p class="state" role="status">Loading device…</p>
      } @else if (loadError()) {
        <div class="state" role="alert">
          <p>{{ loadError() }}</p>
          <a routerLink="/devices" [queryParams]="backQuery()">Back to the device list</a>
        </div>
      } @else if (device(); as d) {
        <header class="head">
          <h1>{{ d.display_name }}</h1>
          <app-status-indicator [online]="d.is_online" />
          <app-device-changes [fields]="changedFields()" [saving]="saving()" />
        </header>

        <div class="tabs" [inert]="navigating()" role="tablist" aria-label="Device sections">
          @for (t of tabs; track t.id) {
            <button
              type="button"
              role="tab"
              class="tab"
              [id]="'tab-' + t.id"
              [attr.aria-controls]="'panel-' + t.id"
              [attr.aria-selected]="tab() === t.id"
              [class.active]="tab() === t.id"
              [attr.tabindex]="tab() === t.id ? 0 : -1"
              (keydown)="navigateTab($event, $index)"
              (click)="tab.set(t.id)"
            >
              {{ t.label }}
            </button>
          }
        </div>

        @if (tab() === 'scans') {
          <app-device-scans
            role="tabpanel"
            id="panel-scans"
            [inert]="navigating()"
            aria-labelledby="tab-scans"
            [deviceId]="d.id"
          />
        } @else if (tab() === 'risk') {
          <div role="tabpanel" id="panel-risk" [inert]="navigating()" aria-labelledby="tab-risk">
            @if (saving()) {
              <p class="state" role="status">Waiting for the device to finish saving…</p>
            } @else {
              @if (form().trust !== d.trust_level) {
                <p class="banner info">
                  The score uses saved trust. Your edits on Overview are pending.
                </p>
              }
              <app-device-risk-panel [deviceId]="d.id" />
            }
          </div>
        } @else {
          <div class="grid" role="tabpanel" id="panel-overview" aria-labelledby="tab-overview">
            <form class="card" (ngSubmit)="save()" aria-labelledby="edit-title">
              <h2 id="edit-title">Details</h2>

              <label for="label">Label</label>
              <input
                id="label"
                name="label"
                maxlength="64"
                autocomplete="off"
                [placeholder]="d.name"
                [disabled]="locked()"
                [ngModel]="form().label"
                (ngModelChange)="patchForm({ label: $event })"
              />
              <p class="hint">
                Shown instead of the discovered name ({{ d.name }}{{ nameNote(d) }}).
              </p>

              <label for="group">Group</label>
              <select
                id="group"
                name="group"
                [disabled]="locked()"
                [ngModel]="form().group"
                (ngModelChange)="patchForm({ group: $event })"
              >
                @for (group of groups(); track group.id) {
                  <option [ngValue]="group.id">{{ group.name }}</option>
                }
              </select>

              <label for="type">Device type</label>
              <select
                id="type"
                name="type"
                [disabled]="locked()"
                [ngModel]="form().type"
                (ngModelChange)="patchForm({ type: $event })"
              >
                <option [ngValue]="null">{{ automaticLabel(d) }}</option>
                @for (type of deviceTypes; track type) {
                  <option [ngValue]="type">{{ typeLabels[type] }}</option>
                }
              </select>
              <p class="hint">
                Argowei infers a type from observed evidence. Choose a type here if you want to
                override it.
              </p>

              <label for="trust">Trust level</label>
              <select
                id="trust"
                name="trust"
                [disabled]="locked()"
                [ngModel]="form().trust"
                (ngModelChange)="patchForm({ trust: $event })"
              >
                @for (level of trustLevels; track level) {
                  <option [ngValue]="level">{{ level }}</option>
                }
              </select>

              <label for="notes">Notes</label>
              <textarea
                id="notes"
                name="notes"
                rows="5"
                maxlength="2000"
                [disabled]="locked()"
                [ngModel]="form().notes"
                (ngModelChange)="patchForm({ notes: $event })"
              ></textarea>

              @if (saveError()) {
                <p class="error" role="alert">{{ saveError() }}</p>
              }
              @if (saved()) {
                <p class="ok" role="status">Saved.</p>
              }
              <div class="actions">
                <button type="submit" [disabled]="!dirty() || locked()">
                  {{ saving() ? 'Saving…' : 'Save' }}
                </button>
                <button
                  type="button"
                  class="secondary"
                  [disabled]="!dirty() || locked()"
                  (click)="reset()"
                >
                  Reset
                </button>
              </div>
            </form>

            <div class="card">
              <h2>Profile</h2>
              <dl>
                <dt>MAC address</dt>
                <dd>
                  <code>{{ d.mac_address }}</code>
                  @if (d.locally_administered_mac) {
                    <span
                      class="pill"
                      title="Not assigned by a manufacturer: usually MAC randomization, but also used by virtual interfaces"
                      >private MAC</span
                    >
                  }
                </dd>
                <dt>Type</dt>
                <dd>
                  {{ typeLabels[d.device_type] }}
                  @if (d.type_source === 'manual') {
                    <span class="pill">Manual</span>
                  } @else if (d.device_type !== 'unknown') {
                    <span class="pill" title="Rule-based score out of 100">
                      Inferred · {{ d.inferred.confidence }}/100
                    </span>
                  } @else {
                    <span class="pill">Insufficient evidence</span>
                  }
                </dd>
                <dt>Manufacturer</dt>
                <dd>
                  {{
                    d.vendor ?? (d.locally_administered_mac ? 'Unknown (private MAC)' : 'Unknown')
                  }}
                </dd>
                <dt>First seen</dt>
                <dd [title]="d.first_seen">{{ d.first_seen | timeAgo }}</dd>
                <dt>Last seen</dt>
                <dd [title]="d.last_seen">{{ d.last_seen | timeAgo }}</dd>
              </dl>

              <h2>Why this type?</h2>
              <app-type-evidence [device]="d" />

              <h2>Addresses</h2>
              <app-address-table [addresses]="d.addresses" />

              <h2>Discovered names</h2>
              <app-name-sources [device]="d" />

              <h2>History</h2>
              <p>
                <a routerLink="/events" [queryParams]="{ device: d.id }">Events for this device</a>
              </p>
            </div>
          </div>
        }
      }
    </section>
  `,
  styles: `
    .head {
      display: flex;
      align-items: baseline;
      gap: 1rem;
      flex-wrap: wrap;
    }
    app-device-changes {
      display: contents;
    }
    .head h1 {
      margin: 0;
      font-size: 1.6rem;
      overflow-wrap: anywhere;
    }
    .tabs {
      display: flex;
      gap: 0.3rem;
      margin: 1rem 0;
      border-bottom: 1px solid var(--border);
      overflow-x: auto;
      scrollbar-width: none;
    }
    @media (max-width: 480px) {
      .tabs {
        gap: 0;
      }
      .tab {
        padding-inline: 0.6rem !important;
        font-size: 0.85rem;
      }
    }
    .tab {
      margin: 0;
      padding: 0.5rem 0.9rem;
      min-height: 44px;
      border: 0;
      border-bottom: 2px solid transparent;
      border-radius: 0;
      background: none;
      color: var(--muted);
      font-weight: 600;
      cursor: pointer;
    }
    .tab.active {
      color: var(--text);
      border-bottom-color: var(--accent);
    }
    .tab:focus-visible {
      outline-offset: -3px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 20rem), 1fr));
      gap: 1rem;
      align-items: start;
    }
    .card {
      width: auto;
      padding: clamp(0.95rem, 3vw, 1.4rem);
      overflow-wrap: anywhere;
      border: 1px solid var(--border);
      border-radius: 0.8rem;
      background: var(--bg-card);
      box-shadow: none;
      min-width: 0;
    }
    .card h2 {
      margin: 0 0 0.6rem;
      font-size: 1rem;
    }
    .card h2:not(:first-child) {
      margin-top: 1.4rem;
    }
    select,
    textarea {
      width: 100%;
      padding: 0.7rem 0.8rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: var(--bg-input);
      color: inherit;
      font: inherit;
    }
    textarea {
      resize: vertical;
    }
    .actions {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      margin-top: 1.5rem;
    }
    .actions button {
      margin: 0;
    }
    .actions button.secondary {
      padding: 0.7rem 1.2rem;
    }
    .ok {
      margin: 1rem 0 0;
      color: var(--accent);
    }
    dl {
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: 0.4rem 1rem;
      margin: 0;
    }
    dt {
      color: var(--muted);
    }
    dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
  `,
})
export class DeviceDetail {
  private readonly api = inject(DevicesService);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly params = toSignal(inject(ActivatedRoute).queryParamMap, { requireSync: true });
  protected readonly backQuery = computed(() => inventoryQuery(inventoryFacets(this.params())));
  protected readonly backLabel = computed(() => {
    const { status, trust } = this.backQuery();
    if (!status && trust === 'review') return 'Needs review';
    return status || trust ? 'Filtered devices' : 'All devices';
  });
  protected readonly signedIn = computed(() => this.auth.session()?.kind === 'authenticated');
  // Guards run before a lazy destination finishes loading.
  protected readonly navigating = computed(() => this.router.currentNavigation() !== null);
  protected readonly locked = computed(() => this.saving() || this.navigating());
  private readonly editPrompt = viewChild(DeviceChanges);
  private readonly endEdit = new Subject<void>();
  private readonly saveResult = new Subject<boolean>();

  /** The `:id` route parameter (bound through `withComponentInputBinding`). */
  readonly id = input.required<string>();

  protected readonly tabs = TABS;
  protected readonly tab = signal<Tab>('overview');
  protected readonly trustLevels = TRUST_LEVELS;
  protected readonly deviceTypes = DEVICE_TYPES;
  protected readonly typeLabels = DEVICE_TYPE_LABELS;

  protected navigateTab(event: KeyboardEvent, index: number): void {
    const next = new Map([
      ['ArrowRight', (index + 1) % TABS.length],
      ['ArrowLeft', (index + TABS.length - 1) % TABS.length],
      ['Home', 0],
      ['End', TABS.length - 1],
    ]).get(event.key);
    if (next === undefined) return;
    event.preventDefault();
    this.tab.set(TABS[next].id);
    const list = (event.currentTarget as HTMLButtonElement).parentElement;
    list?.querySelectorAll<HTMLButtonElement>('[role=tab]')[next].focus();
  }

  protected readonly device = signal<Device | null>(null);
  protected readonly groups = signal<Group[]>([]);
  protected readonly loading = signal(true);
  protected readonly loadError = signal<string | null>(null);

  protected readonly form = signal<FormState>(EMPTY_FORM);
  protected readonly saving = signal(false);
  protected readonly saved = signal(false);
  protected readonly saveError = signal<string | null>(null);

  /** What changed compared to the stored device; empty when nothing did. */
  private readonly changes = computed<DevicePatch>(() => {
    const device = this.device();
    return device ? diff(device, this.form()) : {};
  });
  protected readonly changedFields = computed(() =>
    (Object.keys(this.changes()) as (keyof DevicePatch)[]).map((field) => FIELD_NAMES[field]),
  );
  protected readonly dirty = computed(() => this.changedFields().length > 0);

  constructor() {
    // Also runs again when the route changes from one device to another.
    effect((onCleanup) => {
      const id = this.signedIn() ? Number(this.id()) : null;
      onCleanup(() => this.endEdit.next());
      untracked(() => this.load(id));
    });

    effect((onCleanup) => {
      if (!this.dirty() || !this.signedIn()) return;
      const warn = (event: BeforeUnloadEvent) => {
        event.preventDefault();
        event.returnValue = true;
      };
      window.addEventListener('beforeunload', warn);
      onCleanup(() => window.removeEventListener('beforeunload', warn));
    });
  }

  canLeave(): boolean | Observable<boolean> {
    // Logout and session expiry must always be able to remove the profile.
    if (!this.signedIn()) return true;
    if (this.saving()) return this.saveResult.pipe(take(1));
    if (!this.dirty()) return true;
    const prompt = this.editPrompt();
    if (!prompt) return false;
    return prompt.confirmDiscard().pipe(
      // Redirects may run the guard again before the old component is destroyed.
      tap((discard) => {
        if (discard) this.reset();
      }),
    );
  }

  private load(id: number | null): void {
    // Drop private state on expiry even if loading the sign-in page fails.
    this.device.set(null);
    this.groups.set([]);
    this.form.set(EMPTY_FORM);
    this.tab.set('overview');
    this.saving.set(false);
    this.loading.set(id !== null);
    this.loadError.set(null);
    this.saveError.set(null);
    this.saved.set(false);
    if (id === null) return;
    if (!Number.isInteger(id)) {
      this.loadError.set('This is not a valid device.');
      this.loading.set(false);
      return;
    }

    forkJoin({ device: this.api.get(id), groups: this.api.groups() })
      .pipe(takeUntil(this.endEdit))
      .subscribe({
        next: ({ device, groups }) => {
          this.groups.set(groups);
          this.show(device);
          this.loading.set(false);
        },
        error: (error: unknown) => {
          this.loadError.set(describeApiError(error));
          this.loading.set(false);
        },
      });
  }

  private show(device: Device): void {
    this.device.set(device);
    this.form.set(toForm(device));
  }

  protected patchForm(change: Partial<FormState>): void {
    if (this.locked()) return;
    this.saved.set(false);
    this.form.update((form) => ({ ...form, ...change }));
  }

  protected reset(): void {
    const device = this.device();
    if (device) this.form.set(toForm(device));
    this.saveError.set(null);
  }

  protected save(): void {
    const device = this.device();
    const patch = this.changes();
    if (!device || this.locked() || Object.keys(patch).length === 0) return;

    this.saving.set(true);
    this.saveError.set(null);
    this.api
      .update(device.id, patch)
      .pipe(takeUntil(this.endEdit))
      .subscribe({
        next: (updated) => {
          this.show(updated);
          this.saving.set(false);
          this.saved.set(true);
          this.saveResult.next(true);
        },
        error: (error: unknown) => {
          this.saveError.set(describeApiError(error));
          this.saving.set(false);
          this.saveResult.next(false);
        },
      });
  }

  /** The first dropdown entry shows what "automatic" currently means. */
  protected automaticLabel(device: Device): string {
    const { device_type, confidence } = device.inferred;
    return device_type === 'unknown'
      ? 'Automatic (insufficient evidence)'
      : `Automatic (${DEVICE_TYPE_LABELS[device_type]} · ${confidence}/100)`;
  }

  /** ", from mDNS" when a source named the device, nothing while it is just the MAC. */
  protected nameNote(device: Device): string {
    return device.name_source ? `, from ${NAME_SOURCE_LABELS[device.name_source]}` : '';
  }
}

interface FormState {
  label: string;
  group: number;
  trust: TrustLevel;
  /** `null` means automatic: no manual override. */
  type: DeviceType | null;
  notes: string;
}

function toForm(device: Device): FormState {
  return {
    label: device.label ?? '',
    group: device.group_id,
    trust: device.trust_level,
    type: device.type_override,
    notes: device.notes,
  };
}

/** Only what differs from the stored device, in the shape the API takes. */
export function diff(device: Device, form: FormState): DevicePatch {
  const patch: DevicePatch = {};
  if (form.label.trim() !== (device.label ?? '')) patch.label = form.label.trim() || null;
  if (form.notes.trim() !== device.notes) patch.notes = form.notes.trim();
  if (form.group !== device.group_id) patch.group_id = form.group;
  if (form.trust !== device.trust_level) patch.trust_level = form.trust;
  if (form.type !== device.type_override) patch.type_override = form.type;
  return patch;
}
