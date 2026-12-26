import { Component, input } from '@angular/core';
import { RouterLink } from '@angular/router';

import { DiscoveryInterfaceStatus } from '../../core/discovery.models';
import { TimeAgoPipe } from '../../shared/time-ago.pipe';
import { Inventory } from './activity';

@Component({
  selector: 'app-inventory-panel',
  imports: [RouterLink, TimeAgoPipe],
  templateUrl: './inventory-panel.html',
  styleUrl: './inventory-panel.css',
})
export class InventoryPanel {
  readonly inventory = input.required<Inventory | null>();
  readonly interfaces = input.required<DiscoveryInterfaceStatus[] | null>();
  readonly loading = input.required<boolean>();
}
