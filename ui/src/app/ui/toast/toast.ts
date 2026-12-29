import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ButtonComponent } from '../button/button';
import { IconComponent } from '../icon/icon';
import { ToastService } from './toast.service';

@Component({
  selector: 'app-toast', standalone: true, imports: [TranslatePipe, ButtonComponent, IconComponent],
  templateUrl: './toast.html', styleUrl: './toast.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ToastComponent {
  readonly i18n = inject(I18nService); readonly toasts = inject(ToastService); }
