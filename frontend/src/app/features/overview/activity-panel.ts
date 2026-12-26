import { DatePipe } from '@angular/common';
import { Component, computed, input, output, signal } from '@angular/core';
import { RouterLink } from '@angular/router';

import { describeEvent, eventTypeLabel } from '../../core/event-text';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { Activity, Period } from './activity';

@Component({
  selector: 'app-activity-panel',
  imports: [DatePipe, RouterLink, TimeAgoPipe],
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
  protected readonly focusedBucket = computed(() => {
    const index = this.hover() ?? this.selection();
    return index === null ? null : this.data()?.buckets[index];
  });
  protected readonly selected = computed(() => {
    const index = this.selection();
    return index === null ? null : this.data()?.buckets[index];
  });
  protected readonly visibleEvents = computed(() => {
    const selected = this.selected();
    return selected ? selected.events : (this.data()?.events.slice(0, 5) ?? []);
  });
  protected readonly describe = describeEvent;
  protected readonly label = eventTypeLabel;

  protected inspect(index: number): void {
    if (this.selection() === index) this.resumeUpdates.emit();
    else this.selectBucket.emit(index);
  }
}
