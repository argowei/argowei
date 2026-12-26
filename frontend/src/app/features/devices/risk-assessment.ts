import { DatePipe } from '@angular/common';
import { Component, computed, input } from '@angular/core';

import { DeviceRisk } from '../../core/risk.models';

const SIGNALS: Record<DeviceRisk['contributions'][number]['signal'], string> = {
  unknown_device: 'Trust level is unknown',
  unknown_vendor: 'No match in the manufacturer registry',
  new_open_port: 'Port changed from closed to open',
  manually_trusted: 'Manually trusted',
};

const MISSING: Record<NonNullable<DeviceRisk['unavailable_reason']>, string> = {
  insufficient_history: 'Port comparison needs two completed scans.',
  invalid_time: 'The scan timestamps do not establish a valid sequence.',
  expired: 'The latest completed scan is at least 24 hours old.',
  unverified_address: 'The address could not be tied to this device across both scans.',
};

@Component({
  selector: 'app-risk-assessment',
  imports: [DatePipe],
  template: `
    @let risk = review();
    <div class="assessment">
      <section>
        <h3>{{ archived() ? 'Score at the time' : 'Review score' }}</h3>
        <div class="score" [attr.role]="archived() ? null : 'status'">
          <span class="visually-hidden">{{
            archived() ? 'Historical score' : 'Review score'
          }}</span>
          <strong>{{ risk.score }}</strong> / 100
        </div>
        <p>
          {{ archived() ? 'Trust at the time' : 'Saved trust' }}
          <span class="pill trust-{{ risk.trust_level }}">{{ risk.trust_level }}</span>
        </p>
        <p class="muted">
          @if (archived()) {
            This record uses the evidence and rule weights available at the time.
          } @else {
            Higher scores suggest closer review. A low score can reflect missing evidence. This
            estimate never changes access.
          }
        </p>
        <p class="stamp">Evaluated {{ risk.evaluated_at | date: stamp : 'UTC' }} UTC</p>
        @if (rules().length) {
          <details [open]="archived()">
            <summary>
              Rule weights
              @if (disabledCount()) {
                <span class="pill">{{ disabledCount() }} disabled</span>
              }
            </summary>
            <p class="hint">Points for each rule when it applies.</p>
            <dl>
              @for (rule of rules(); track rule.label) {
                <dt>{{ rule.label }}</dt>
                <dd>{{ rule.points === 0 ? 'Off' : signed(rule.points) }}</dd>
              }
            </dl>
          </details>
        }
      </section>

      <section>
        <h3>Contributing signals</h3>
        <ul class="signals">
          @for (item of risk.contributions; track item.signal) {
            <li>
              <span>{{ signals[item.signal] }}</span>
              <strong>{{ signed(item.points) }}</strong>
            </li>
          } @empty {
            <li>No rules contributed points.</li>
          }
        </ul>
        @if (risk.contributions.length) {
          <p class="hint">Each signal counts once. Scores stay between 0 and 100.</p>
        }

        @if (risk.gaps.length) {
          <h3>Evidence limits</h3>
          <ul class="limits">
            @for (gap of risk.gaps; track gap) {
              <li>
                @switch (gap) {
                  @case ('local_address') {
                    Manufacturer lookup skips private MAC addresses.
                  }
                  @case ('no_vendor_lookup') {
                    No valid MAC was available for a manufacturer lookup.
                  }
                  @case ('no_scan_comparison') {
                    {{
                      risk.unavailable_reason
                        ? missing[risk.unavailable_reason]
                        : 'No port comparison is available.'
                    }}
                  }
                  @case ('target_changed') {
                    The scans used different addresses.
                  }
                  @case ('uncompared_ports') {
                    @if (risk.ports.state === 'compared') {
                      Open ports without a clear prior state: {{ risk.ports.uncompared }}.
                    }
                  }
                }
              </li>
            }
          </ul>
        }

        @if (archived() && risk.discovery; as source) {
          <h3>First observation</h3>
          <dl>
            <dt>Discovery scan #{{ source.scan_id }}</dt>
            <dd>{{ source.observed_at | date: stamp : 'UTC' }} UTC</dd>
          </dl>
        }

        @if (risk.scans.length) {
          <h3>Completed scans</h3>
          @if (risk.ports.state === 'compared') {
            <p>Confirmed openings: {{ risk.ports.opened }}</p>
          }
          <dl>
            @for (scan of risk.scans; track scan.id) {
              <dt>{{ $first ? 'Latest' : 'Previous' }} #{{ scan.id }}</dt>
              <dd>{{ scan.finished_at | date: stamp : 'UTC' }} UTC</dd>
            }
            @if (risk.ports_expire_at) {
              <dt>{{ archived() ? 'Evidence cutoff' : 'Evidence expires by' }}</dt>
              <dd>{{ risk.ports_expire_at | date: stamp : 'UTC' }} UTC</dd>
            }
          </dl>
        }
      </section>
    </div>
  `,
  styles: `
    :host {
      display: block;
    }
    .signals li {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.6rem;
    }
    h3,
    ul,
    dl,
    dd {
      margin: 0;
    }
    h3 {
      font-size: 1rem;
      margin-bottom: 0.65rem;
    }
    h3:not(:first-child) {
      border-top: 1px solid var(--border);
      margin-top: 1.2rem;
      padding-top: 1.1rem;
    }
    .assessment {
      display: grid;
      gap: 1rem;
      grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
      align-items: start;
      font-variant-numeric: tabular-nums;
    }
    section {
      padding: clamp(1rem, 3vw, 1.4rem);
      border-radius: var(--radius);
      background: var(--bg-card);
      border: 1px solid var(--border);
    }
    .score {
      color: var(--muted);
      font-size: 1.15rem;
    }
    .score strong {
      color: var(--accent);
      font-size: 2.6rem;
      letter-spacing: -0.04em;
      line-height: 1.1;
    }
    .stamp,
    dl {
      color: var(--muted);
      font-size: 0.84rem;
      margin-bottom: 0;
    }
    .signals {
      padding: 0;
    }
    details {
      margin-top: 1rem;
      border-top: 1px solid var(--border);
    }
    summary {
      scroll-margin-block: 5rem;
      padding: 0.75rem 0;
      cursor: pointer;
      color: var(--accent);
      font-weight: 600;
    }
    summary:focus-visible {
      outline: 2px solid var(--accent);
    }
    details dl {
      display: grid;
      grid-template-columns: minmax(0, 1fr) max-content;
      margin-top: 0.65rem;
    }
    details dd {
      color: var(--text);
      text-align: right;
      margin: 0;
    }
    .signals li + li,
    .limits li + li {
      margin-top: 0.5rem;
    }
    .signals strong {
      flex: none;
      white-space: nowrap;
      padding: 0.12rem 0.55rem;
      border-radius: 0.4rem;
      background: var(--accent-surface);
      color: var(--accent-text);
    }
    .limits {
      padding-left: 1.15rem;
    }
    .limits li::marker {
      color: var(--warn);
    }
    dl {
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 0.4rem 1rem;
    }
    dd {
      text-align: right;
    }
    @media (max-width: 930px) {
      .assessment {
        grid-template-columns: minmax(0, 1fr);
      }
    }
    @media (max-width: 480px) {
      dl {
        display: block;
      }
      dd {
        text-align: left;
        margin-bottom: 0.55rem;
      }
    }
  `,
})
export class RiskAssessment {
  readonly review = input.required<DeviceRisk>();
  readonly archived = input(false);
  protected readonly signals = SIGNALS;
  protected readonly missing = MISSING;
  protected readonly stamp = 'd MMM y, HH:mm:ss';
  protected readonly rules = computed(() => {
    const weights = this.review().weights;
    if (!weights) return [];
    return [
      { label: SIGNALS.unknown_device, points: weights.unknown_device },
      { label: SIGNALS.unknown_vendor, points: weights.unknown_vendor },
      { label: SIGNALS.new_open_port, points: weights.new_open_port },
      { label: SIGNALS.manually_trusted, points: -weights.trusted_discount },
    ];
  });
  protected readonly disabledCount = computed(
    () => this.rules().filter((rule) => rule.points === 0).length,
  );

  protected signed(points: number): string {
    return points > 0 ? '+' + points : String(points);
  }
}
