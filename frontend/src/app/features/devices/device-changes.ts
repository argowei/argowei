import { Component, ElementRef, input, viewChild } from '@angular/core';
import { Observable, Subject, defer, finalize, take } from 'rxjs';

@Component({
  selector: 'app-device-changes',
  template: `
    @if (fields().length) {
      <span class="change-count" role="status">
        @if (saving()) {
          Saving…
        } @else {
          {{ fields().length }} unsaved {{ fields().length === 1 ? 'change' : 'changes' }}
        }
      </span>
    }
    <dialog
      #dialog
      aria-labelledby="discard-title"
      aria-describedby="discard-description"
      (cancel)="$event.preventDefault(); decision.next(false)"
    >
      <h2 id="discard-title">Discard changes?</h2>
      <p id="discard-description">Leaving this device will discard your edits to these fields.</p>
      <ul>
        @for (field of fields(); track field) {
          <li class="pill">{{ field }}</li>
        }
      </ul>
      <div class="choices">
        <button type="button" autofocus (click)="decision.next(false)">Keep editing</button>
        <button type="button" class="secondary discard" (click)="decision.next(true)">
          Discard changes
        </button>
      </div>
    </dialog>
  `,
  styles: `
    .change-count {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      font-size: 0.82rem;
      color: var(--warn);
    }
    .change-count::before {
      content: '';
      width: 0.45rem;
      height: 0.45rem;
      border-radius: 50%;
      background: currentColor;
    }
    dialog {
      width: min(26rem, calc(100% - 2rem));
      max-height: calc(100dvh - 2rem);
      padding: clamp(1rem, 5vw, 1.5rem);
      background: var(--bg-card);
      color: var(--text);
      border: 1px solid var(--line-strong);
      border-radius: var(--radius);
      box-shadow: 0 16px 64px #0006;
    }
    dialog::backdrop {
      background: #070912bc;
    }
    h2 {
      margin: 0;
      font-size: 1.2rem;
    }
    p {
      line-height: 1.5;
      color: var(--muted);
      margin: 0.6rem 0 0.85rem;
    }
    ul {
      display: flex;
      flex-wrap: wrap;
      gap: 0.4rem;
      list-style: none;
      margin: 0;
      padding: 0;
    }
    li {
      color: var(--text);
      border-color: var(--line-strong);
      padding: 0.25rem 0.6rem;
    }
    .choices {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(100%, 9rem), 1fr));
      gap: 0.6rem;
      margin-top: 1.5rem;
    }
    .choices button {
      margin: 0;
      min-height: 44px;
      padding: 0.55rem 0.65rem;
    }
    button.discard {
      border-color: var(--line-strong);
      color: var(--danger);
    }
    button.discard:hover {
      background: var(--bg-hover);
    }
  `,
})
export class DeviceChanges {
  readonly fields = input.required<string[]>();
  readonly saving = input.required<boolean>();
  protected readonly decision = new Subject<boolean>();
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');

  confirmDiscard(): Observable<boolean> {
    // A superseding navigation can unsubscribe without a button click.
    return defer(() => {
      const dialog = this.dialog().nativeElement;
      dialog.showModal();
      return this.decision.pipe(
        take(1),
        finalize(() => dialog.close()),
      );
    });
  }
}
