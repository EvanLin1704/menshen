import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { encodeQr, qrPath } from '../../lib/qr';
@Component({
  imports: [TranslatePipe],
  selector: 'app-qr-code', standalone: true,
  template: `@if (image(); as qr) { <svg role="img" [attr.aria-label]="'Authenticator enrollment QR code' | t: i18n.language()" [attr.viewBox]="'0 0 ' + qr.extent + ' ' + qr.extent" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white" /><path [attr.d]="qr.path" fill="black" /></svg> } @else { <p>{{ 'Use the text secret to enroll; this URL exceeds QR capacity.' | t: i18n.language() }}</p> }`,
  styleUrl: './qr-code.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class QrCodeComponent {
  readonly i18n = inject(I18nService);
  readonly text = input.required<string>();
  readonly image = computed(() => { try { const qr = encodeQr(this.text()); return { path: qrPath(qr), extent: qr.size + 8 }; } catch { return null; } });
}
