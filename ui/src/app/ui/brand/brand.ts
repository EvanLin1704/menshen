import { ChangeDetectionStrategy, Component } from '@angular/core';
import { MARK_GATE, MARK_SHIELD, MARK_SHIELD_STROKE, MARK_VIEWBOX, WORDMARK_PATH, WORDMARK_STROKE, WORDMARK_VIEWBOX } from './brand-geometry';

@Component({
  selector: 'app-brand-mark', standalone: true,
  template: `<svg [attr.viewBox]="viewBox" aria-hidden="true" focusable="false"><path [attr.d]="shield" fill="none" stroke="currentColor" [attr.stroke-width]="stroke" stroke-linejoin="round" /><path [attr.d]="gate" fill="currentColor" /></svg>`,
  styleUrl: './brand-mark.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { 'aria-hidden': 'true' },
})
export class BrandMarkComponent {
  protected readonly viewBox = MARK_VIEWBOX;
  protected readonly shield = MARK_SHIELD;
  protected readonly stroke = MARK_SHIELD_STROKE;
  protected readonly gate = MARK_GATE;
}

@Component({
  selector: 'app-brand-wordmark', standalone: true,
  template: `<svg [attr.viewBox]="viewBox" role="img" aria-label="Menshen" focusable="false"><path [attr.d]="path" fill="none" stroke="currentColor" [attr.stroke-width]="stroke" stroke-linejoin="round" /></svg>`,
  styleUrl: './brand-wordmark.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class BrandWordmarkComponent {
  protected readonly viewBox = WORDMARK_VIEWBOX;
  protected readonly path = WORDMARK_PATH;
  protected readonly stroke = WORDMARK_STROKE;
}
