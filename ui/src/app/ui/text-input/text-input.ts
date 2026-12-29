import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, forwardRef, inject, input, Renderer2, signal, viewChild } from '@angular/core';
import type { ElementRef } from '@angular/core';
import { NG_VALUE_ACCESSOR } from '@angular/forms';
import type { ControlValueAccessor } from '@angular/forms';

@Component({
  imports: [TranslatePipe],
  selector: 'app-text-input',
  standalone: true,
  templateUrl: './text-input.html',
  styleUrl: './text-input.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  providers: [{ provide: NG_VALUE_ACCESSOR, useExisting: forwardRef(() => TextInputComponent), multi: true }],
})
export class TextInputComponent implements ControlValueAccessor {
  readonly i18n = inject(I18nService);
  readonly inputId = input.required<string>();
  readonly label = input.required<string>();
  readonly type = input<'text' | 'email' | 'password'>('text');
  readonly autocomplete = input('off');
  readonly inputmode = input<'text' | 'email' | 'numeric'>('text');
  readonly hint = input('');
  readonly error = input('');
  readonly required = input(false);
  readonly value = signal('');
  readonly disabled = signal(false);
  private readonly control = viewChild<ElementRef<HTMLInputElement>>('control');
  private readonly renderer = inject(Renderer2);
  private onChange: ((value: string) => void) | undefined;
  private onTouched: (() => void) | undefined;

  writeValue(value: unknown): void {
    const next = typeof value === 'string' ? value : '';
    this.value.set(next);
    const control = this.control();
    if (control !== undefined) this.renderer.setProperty(control.nativeElement, 'value', next);
  }
  registerOnChange(fn: (value: string) => void): void { this.onChange = fn; }
  registerOnTouched(fn: () => void): void { this.onTouched = fn; }
  setDisabledState(disabled: boolean): void { this.disabled.set(disabled); }
  updateValue(event: Event): void {
    if (event.target instanceof HTMLInputElement) {
      this.value.set(event.target.value);
      this.onChange?.(event.target.value);
    }
  }
  touch(): void { this.onTouched?.(); }
}
