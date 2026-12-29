import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import type { IconName } from './icon-names';

@Component({
  selector: 'app-icon', standalone: true,
  template: `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use [attr.href]="'assets/icons.svg#' + name()" /></svg>`,
  styleUrl: './icon.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { 'aria-hidden': 'true' },
})
export class IconComponent { readonly name = input.required<IconName>(); }
