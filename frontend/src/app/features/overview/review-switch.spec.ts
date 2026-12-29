import { TestBed } from '@angular/core/testing';
import { ReviewSwitch } from './review-switch';

describe('Review switch', () => {
  function render() {
    const fixture = TestBed.createComponent(ReviewSwitch);
    const el: HTMLElement = fixture.nativeElement;
    fixture.detectChanges();
    const trigger = el.querySelector<HTMLButtonElement>('.switcher')!;
    const [latest, since] = el.querySelectorAll<HTMLButtonElement>('.menu button');
    const toggle = () => {
      trigger.click();
      fixture.detectChanges();
    };
    return { fixture, trigger, latest, since, toggle };
  }

  it('focuses the active view and returns focus on selection or Escape', () => {
    const { fixture, trigger, latest, since, toggle } = render();
    expect(trigger.textContent).toContain('Latest changes');
    toggle();
    expect(document.activeElement).toBe(latest);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    since.click();
    fixture.detectChanges();
    expect(trigger.textContent).toContain('Since last review');
    expect(since.getAttribute('aria-pressed')).toBe('true');
    expect(document.activeElement).toBe(trigger);
    toggle();
    expect(document.activeElement).toBe(since);
    since.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);
    expect(fixture.componentInstance.reviewing()).toBe(true);
  });

  it('dismisses on outside click or focus without changing the view', () => {
    const { fixture, trigger, toggle } = render();
    for (const type of ['click', 'focusin']) {
      toggle();
      document.body.dispatchEvent(new Event(type, { bubbles: true }));
      fixture.detectChanges();
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(fixture.componentInstance.reviewing()).toBe(false);
    }
  });
});
