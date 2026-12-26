import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';

import { providePageTesting } from '../../testing';
import { LOAD_TOPOLOGY, Topology } from './topology';

describe('Topology inventory link', () => {
  async function render() {
    const mount = vi.fn();
    TestBed.configureTestingModule({
      providers: [
        ...providePageTesting(),
        { provide: LOAD_TOPOLOGY, useValue: async () => ({ mount }) },
      ],
    });
    const fixture = TestBed.createComponent(Topology);
    fixture.detectChanges();
    await fixture.whenStable();
    const [, , , , select] = mount.mock.calls[0];
    const el: HTMLElement = fixture.nativeElement;
    const link = el.querySelector<HTMLAnchorElement>('#inventory-link')!;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
    return {
      link,
      navigate,
      choose(id: number | null) {
        select(id);
        fixture.detectChanges();
      },
    };
  }

  it('routes to the current selection and clears the destination when there are no matches', async () => {
    const { link, navigate, choose } = await render();
    expect(link.hasAttribute('href')).toBe(false);
    choose(7);
    expect(link.getAttribute('href')).toBe('/devices/7');
    choose(42);
    expect(link.getAttribute('href')).toBe('/devices/42');
    link.click();
    expect(navigate).toHaveBeenCalledOnce();
    expect(navigate.mock.calls[0][0].toString()).toBe('/devices/42');
    choose(null);
    expect(link.hasAttribute('href')).toBe(false);
  });

  it('leaves modified clicks to the browser', async () => {
    const { link, navigate, choose } = await render();
    choose(9);
    const click = new MouseEvent('click', { ctrlKey: true, cancelable: true, bubbles: true });
    let intercepted = true;
    link.addEventListener('click', (event) => {
      intercepted = event.defaultPrevented;
      event.preventDefault();
    });
    link.dispatchEvent(click);
    expect(intercepted).toBe(false);
    expect(navigate).not.toHaveBeenCalled();
  });
});
