import { Component, computed, input, signal } from '@angular/core';

import { TimelineEvent } from '../../core/event.models';
import { duration, offlineEvidence } from '../../core/event-text';

/** Keep the recorded precision and offset, including fractions finer than milliseconds. */
function timestamp(value: unknown): string | null {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return null;
  const date =
    /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(
      value,
    );
  if (!date || !new Date(date[1]).toISOString().startsWith(date[1])) return null;
  return value;
}

@Component({
  selector: 'app-offline-evidence',
  template: `
    <details #panel (toggle)="expanded.set(panel.open)">
      <summary>
        Offline evidence
        <span class="visually-hidden">
          @if (event().device; as device) {
            for {{ device.display_name }}
          }
          (event {{ event().id }})
        </span>
      </summary>
      @if (expanded()) {
        @if (figures(); as data) {
          <div class="record">
            <p class="comparison" [class.warning]="data.met === false">
              @if (data.met === null) {
                Not enough data to compare both minimums.
              } @else if (data.met) {
                Both minimums were met.
              } @else {
                A recorded value is below its minimum. Check the original observations.
              }
            </p>
            <table>
              <caption class="visually-hidden">
                Recorded evidence and policy at the time of this event
              </caption>
              <thead>
                <tr>
                  <th scope="col">Measure</th>
                  <th scope="col">Recorded</th>
                  <th scope="col">Minimum</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">Missed scans</th>
                  <td>{{ data.missed ?? 'No data' }}</td>
                  <td>{{ data.minimumScans ?? 'No data' }}</td>
                </tr>
                <tr>
                  <th scope="row">Silence</th>
                  <td>{{ elapsed(data.silent) }}</td>
                  <td>{{ elapsed(data.minimumSeconds) }}</td>
                </tr>
              </tbody>
            </table>
            <dl>
              <div>
                <dt>Interface</dt>
                <dd>{{ networkInterface() }}</dd>
              </div>
              @for (time of times(); track time.label) {
                <div>
                  <dt>{{ time.label }}</dt>
                  <dd>
                    @if (time.value; as at) {
                      <time [attr.datetime]="at">{{
                        at.replace('T', ' ').replace('Z', ' UTC')
                      }}</time>
                    } @else {
                      Unavailable
                    }
                  </dd>
                </div>
              }
            </dl>
            <p class="muted">
              The rule uses both minimums. Sleep or packet loss can also explain missed replies.
            </p>
          </div>
        }
      }
    </details>
  `,
  styles: `
    :host {
      display: block;
      font-size: 0.875rem;
    }
    summary {
      width: fit-content;
      margin-block: 0.4rem 0.15rem;
      padding: 0.35rem 0.2rem;
      border-radius: 0.3rem;
      color: var(--accent);
      cursor: pointer;
      scroll-margin-block: 5rem;
    }
    summary:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    .record {
      margin-top: 0.4rem;
      max-width: 46rem;
      padding: 0.85rem;
      border: 1px solid var(--border);
      border-radius: 0.6rem;
      background: var(--bg-input);
      font-variant-numeric: tabular-nums;
      line-height: 1.45;
    }
    p,
    dl,
    dd {
      margin: 0;
    }
    .comparison {
      font-weight: 600;
    }
    .warning {
      color: var(--warn);
    }
    table {
      width: 100%;
      table-layout: fixed;
      border-collapse: collapse;
      margin-top: 0.5rem;
    }
    th,
    td {
      padding: 0.4rem 0;
      text-align: left;
      border-bottom: 1px solid var(--border);
    }
    th:not(:last-child),
    td:not(:last-child) {
      padding-inline-end: 0.4rem;
    }
    th {
      font-weight: 500;
    }
    thead th,
    dt {
      color: var(--muted);
    }
    dl {
      display: flex;
      flex-wrap: wrap;
      gap: 0.45rem 1.5rem;
      margin: 0.75rem 0;
    }
    dl div {
      min-width: 0;
    }
    dd:has(time) {
      text-wrap: balance;
    }
    @media (max-width: 640px), (pointer: coarse) {
      summary {
        min-height: 44px;
        padding-block: 0.85rem;
      }
    }
  `,
})
export class OfflineEvidence {
  readonly event = input.required<TimelineEvent>();
  protected readonly expanded = signal(false);
  protected readonly figures = computed(() => offlineEvidence(this.event()));
  protected readonly networkInterface = computed(() => {
    const name = this.event().payload?.['interface'];
    return typeof name === 'string' && name.trim() ? name : 'Unavailable';
  });
  protected readonly times = computed(() => [
    { label: 'Last seen', value: timestamp(this.event().payload?.['last_seen']) },
    { label: 'Marked offline', value: timestamp(this.event().occurred_at) },
  ]);

  protected elapsed(seconds: number | null): string {
    return seconds === null ? 'No data' : duration(seconds);
  }
}
