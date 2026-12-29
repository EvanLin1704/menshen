import { ChangeDetectionStrategy, Component, booleanAttribute, input } from '@angular/core';

@Component({
  selector: 'button[appButton], a[appButton]',
  standalone: true,
  template: '<ng-content />',
  styleUrl: './button.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '[attr.data-variant]': 'variant()', '[attr.data-size]': 'size()', '[attr.data-icon-only]': 'iconOnly() || null' },
})
export class ButtonComponent {
  readonly variant = input<'primary' | 'secondary' | 'danger' | 'ghost' | 'danger-ghost'>('secondary');
  readonly size = input<'sm' | 'md'>('md');
  readonly iconOnly = input(false, { transform: booleanAttribute });
}
