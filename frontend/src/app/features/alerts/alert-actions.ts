import { Component, computed, input, output } from '@angular/core';

import { Alert, SuggestedAction } from '../../core/alerts.models';

export type AlertTrustLevel = 'trusted' | 'restricted';
export type AlertAction = 'acknowledge' | 'resolve' | AlertTrustLevel;

function choices(alert: Alert) {
  const available: (SuggestedAction & { level: AlertTrustLevel })[] = [];
  const reasons = new Map<string, SuggestedAction[]>();
  const suggestions = alert.payload.suggested_actions ?? [];
  for (const suggestion of suggestions) {
    const { action, available: enabled, reason } = suggestion;
    const level = action === 'trust' ? 'trusted' : action === 'restrict' ? 'restricted' : null;
    if (level && enabled && alert.device) {
      available.push({ ...suggestion, level });
      continue;
    }

    // An API flag alone cannot enable an action this client cannot perform.
    const why =
      level && !alert.device
        ? 'This device is no longer in the inventory.'
        : reason?.trim() || 'This action is unavailable in this dashboard.';
    const group = reasons.get(why) ?? [];
    group.push(suggestion);
    reasons.set(why, group);
  }
  return {
    available,
    unavailable: Array.from(reasons, ([reason, actions]) => ({ reason, actions })),
    disabledCount: suggestions.length - available.length,
  };
}

/** Keep alert state changes distinct from changes to the underlying device. */
@Component({
  selector: 'app-alert-actions',
  template: `
    @let options = actions();
    <div class="groups">
      @if (options.available.length) {
        <fieldset>
          <legend>Set trust and resolve</legend>
          <div class="buttons">
            @for (choice of options.available; track choice.action) {
              <button
                type="button"
                class="secondary"
                [attr.aria-describedby]="'trust-note-' + alert().id"
                [title]="choice.effect ?? ''"
                [disabled]="busy()"
                (click)="chooseAction.emit(choice.level)"
              >
                {{ choice.label }}
              </button>
            }
          </div>
          <p class="hint" [id]="'trust-note-' + alert().id">Network access stays unchanged.</p>
        </fieldset>
      }
      <fieldset>
        <legend>Alert only</legend>
        <div class="buttons">
          @if (alert().status === 'open') {
            <button
              type="button"
              class="secondary"
              [disabled]="busy()"
              (click)="chooseAction.emit('acknowledge')"
            >
              Acknowledge
            </button>
          }
          <button
            type="button"
            class="secondary"
            [disabled]="busy()"
            (click)="chooseAction.emit('resolve')"
          >
            Resolve
          </button>
        </div>
      </fieldset>
    </div>

    @if (options.disabledCount) {
      <details>
        <summary>Unavailable actions ({{ options.disabledCount }})</summary>
        @for (group of options.unavailable; track group.reason; let index = $index) {
          @let reasonId = 'action-note-' + alert().id + '-' + index;
          <div class="buttons">
            @for (choice of group.actions; track choice.action) {
              <button
                type="button"
                class="secondary"
                disabled
                [title]="group.reason"
                [attr.aria-describedby]="reasonId"
              >
                {{ choice.label }}
              </button>
            }
          </div>
          <p class="hint" [id]="reasonId">{{ group.reason }}</p>
        }
      </details>
    }
  `,
  styles: `
    .groups,
    .buttons {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
    }
    .groups {
      justify-content: space-between;
      gap: 0.8rem;
      padding-top: 0.8rem;
      border-top: 1px solid var(--border);
    }
    fieldset {
      min-width: 0;
      border: 0;
      margin: 0;
      padding: 0;
    }
    legend {
      color: var(--muted);
      font-size: 0.82rem;
      font-weight: 600;
      padding: 0;
      margin-bottom: 0.4rem;
    }
    button {
      overflow-wrap: anywhere;
      min-height: 36px;
    }
    summary {
      cursor: pointer;
      width: fit-content;
      max-width: 100%;
      border-radius: 0.3rem;
      color: var(--accent);
      font-size: 0.85rem;
      padding-block: 0.6rem;
      margin-top: 0.2rem;
    }
    summary:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    details button:disabled {
      opacity: 1;
      color: var(--muted);
      border-style: dashed;
    }
    .hint {
      overflow-wrap: anywhere;
    }
    .hint + .buttons {
      margin-top: 0.7rem;
    }
    @media (max-width: 580px) {
      fieldset {
        width: 100%;
      }
      button,
      summary {
        min-height: 44px;
      }
      summary {
        padding-block: 0.85rem;
      }
      button.secondary {
        flex: 1 1 0;
        min-width: 0;
        padding-inline: 0.25rem;
      }
    }
  `,
})
export class AlertActions {
  readonly alert = input.required<Alert>();
  readonly busy = input.required<boolean>();
  readonly chooseAction = output<AlertAction>();
  protected readonly actions = computed(() => choices(this.alert()));
}
