import { DatePipe } from '@angular/common';
import {
  Component,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
  untracked,
} from '@angular/core';
import { RouterLink } from '@angular/router';

import { describeEvent, eventTypeLabel } from '../../core/event-text';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { Activity, Period } from './activity';
import { ChangeReview } from './change-review';
import { ReviewSwitch } from './review-switch';

@Component({
  selector: 'app-activity-panel',
  imports: [DatePipe, RouterLink, TimeAgoPipe, ReviewSwitch],
  providers: [ChangeReview],
  templateUrl: './activity-panel.html',
  styleUrl: './activity-panel.css',
})
export class ActivityPanel {
  readonly data = input.required<Activity | null>();
  readonly period = input.required<Period>();
  readonly loading = input.required<boolean>();
  readonly selection = input.required<number | null>();
  readonly selectBucket = output<number>();
  readonly resumeUpdates = output<void>();
  readonly periodChange = output<Period>();
  protected readonly hover = signal<number | null>(null);
  protected readonly reviewing = signal(false);
  protected readonly review = inject(ChangeReview);
  protected readonly showReview = computed(() => this.reviewing() && this.selection() === null);

  constructor() {
    effect(() => {
      if (!this.showReview()) {
        this.review.pause();
      } else if (!this.loading()) {
        untracked(() => this.review.sync());
      }
    });
  }

  protected readonly focusedBucket = computed(() => {
    const index = this.hover() ?? this.selection();
    return index === null ? null : this.data()?.buckets[index];
  });
  protected readonly selected = computed(() => {
    const index = this.selection();
    return index === null ? null : this.data()?.buckets[index];
  });
  protected readonly visibleEvents = computed(() => {
    if (this.showReview()) return this.review.events();
    const selected = this.selected();
    return selected ? selected.events : (this.data()?.events.slice(0, 5) ?? []);
  });
  protected readonly describe = describeEvent;
  protected readonly label = eventTypeLabel;

  protected reviewFormat(at: string): string {
    return new Date(at).toDateString() === new Date().toDateString() ? 'HH:mm' : 'MMM d, HH:mm';
  }

  protected inspect(index: number): void {
    if (this.selection() === index) this.resumeUpdates.emit();
    else this.selectBucket.emit(index);
  }
}
