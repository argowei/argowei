import { Component, effect, inject, input, signal } from '@angular/core';

import { describeApiError } from '../../core/api-error';
import { DevicesService } from '../../core/devices.service';
import { DeviceRisk } from '../../core/risk.models';
import { RiskAssessment } from './risk-assessment';
import { RiskHistory } from './risk-history';

const EXPIRED = 'Port evidence has expired. Refresh to check the latest assessment.';

@Component({
  selector: 'app-device-risk-panel',
  imports: [RiskAssessment, RiskHistory],
  host: {
    '(window:pageshow)': 'checkExpiry()',
    '(window:focus)': 'checkExpiry()',
    '(document:visibilitychange)': 'checkExpiry()',
  },
  template: `
    <div class="toolbar">
      <h2>Risk assessment</h2>
      <button type="button" class="secondary" [attr.aria-disabled]="loading()" (click)="refresh()">
        Refresh
      </button>
    </div>
    @if (loading()) {
      <p class="state" role="status">Loading assessment…</p>
    } @else if (notice()) {
      <p class="state" role="alert">{{ notice() }}</p>
    } @else if (review(); as risk) {
      <app-risk-assessment [review]="risk" />
    }
    <app-risk-history [deviceId]="deviceId()" [revision]="revision()" />
  `,
  styles: `
    :host {
      display: block;
      overflow-wrap: anywhere;
      line-height: 1.5;
    }
    .toolbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.6rem;
      margin-bottom: 0.75rem;
    }
    button {
      min-height: 44px;
      scroll-margin-block: 5rem;
    }
    h2 {
      margin: 0;
      font-size: 1.1rem;
    }
  `,
})
export class DeviceRiskPanel {
  private readonly api = inject(DevicesService);
  protected readonly revision = signal(0);
  private expiresAt: number | null = null;
  readonly deviceId = input.required<number>();
  protected readonly review = signal<DeviceRisk | null>(null);
  protected readonly notice = signal('');
  protected readonly loading = signal(true);

  constructor() {
    effect((onCleanup) => {
      const id = this.deviceId();
      this.revision();
      this.clear('');
      this.loading.set(true);
      const requested = Date.now();
      let expiry: ReturnType<typeof setTimeout> | undefined;
      const request = this.api.risk(id).subscribe({
        next: (risk) => {
          this.loading.set(false);
          if (risk.device_id !== id) {
            this.clear('The assessment belongs to a different device.');
            return;
          }
          if (risk.ports_expire_at) {
            // Use the server's clock for the interval. Count the entire
            // request against it so a slow response cannot extend the window.
            const interval = Date.parse(risk.ports_expire_at) - Date.parse(risk.evaluated_at);
            const remaining = interval - Math.max(0, Date.now() - requested);
            if (!(remaining > 0)) {
              this.clear(EXPIRED);
              return;
            }
            this.expiresAt = requested + interval;
            expiry = setTimeout(() => this.clear(EXPIRED), remaining);
          }
          this.review.set(risk);
        },
        error: (error: unknown) => {
          this.loading.set(false);
          this.clear('Could not load the assessment. ' + describeApiError(error));
        },
      });
      onCleanup(() => {
        request.unsubscribe();
        clearTimeout(expiry);
      });
    });
  }

  protected refresh(): void {
    if (!this.loading()) this.revision.update((value) => value + 1);
  }

  // A suspended tab can resume before its timer gets a chance to fire.
  protected checkExpiry(): void {
    if (this.expiresAt !== null && Date.now() >= this.expiresAt) this.clear(EXPIRED);
  }

  private clear(message: string): void {
    this.expiresAt = null;
    this.review.set(null);
    this.notice.set(message);
  }
}
