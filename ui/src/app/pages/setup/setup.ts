import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { LanguageSwitchComponent } from '../../core/i18n/language-switch';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { SetupRequestSchema, grammarMessages } from '@npc/shared';
import { AuthService } from '../../core/api/auth.service';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, zodValidator } from '../../core/forms/zod-validator';
import { ButtonComponent } from '../../ui/button/button';
import { IconComponent } from '../../ui/icon/icon';
import { BrandMarkComponent, BrandWordmarkComponent } from '../../ui/brand/brand';
import { TextInputComponent } from '../../ui/text-input/text-input';

const setupFormSchema = SetupRequestSchema.extend({ confirmation: SetupRequestSchema.shape.password })
  .refine(value => value.password === value.confirmation, { path: ['confirmation'], message: 'Passwords must match.' });
@Component({
  selector: 'app-setup', standalone: true,
  imports: [LanguageSwitchComponent, TranslatePipe, ReactiveFormsModule, ButtonComponent, IconComponent, BrandMarkComponent, BrandWordmarkComponent, TextInputComponent],
  templateUrl: './setup.html', styleUrl: '../auth-layout.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SetupComponent {
  readonly i18n = inject(I18nService);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  readonly state = new ActionState();
  readonly errorFor = fieldError;
  readonly rules = grammarMessages;
  readonly form = new FormGroup({
    email: new FormControl('', { nonNullable: true }),
    name: new FormControl('', { nonNullable: true }), password: new FormControl('', { nonNullable: true }),
    confirmation: new FormControl('', { nonNullable: true }),
  }, { validators: zodValidator(setupFormSchema) });
  constructor() { this.i18n.applyBrowserLanguage(); }
  submit(): Promise<void> {
    return this.state.run(async () => {
      const { email, name, password } = setupFormSchema.parse(this.form.getRawValue());
      await this.auth.setup({ email, name, password, language: this.i18n.language() });
      this.form.reset();
      await this.router.navigateByUrl('/dashboard');
    }, this.form);
  }
}
