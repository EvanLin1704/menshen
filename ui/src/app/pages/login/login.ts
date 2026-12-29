import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { LanguageSwitchComponent } from '../../core/i18n/language-switch';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { LoginRequestSchema, PasskeyLoginOptionsSchema, SessionInfoSchema, RecoveryCode, TotpCode, grammarMessages } from '@npc/shared';
import { authenticatePasskey, passkeysSupported } from '../account/passkey-browser';
import { factorPasskeyOptions } from './passkey-options';
import { ApiClient, ApiClientError, safeNext } from '../../core/api/api-client';
import { AuthService } from '../../core/api/auth.service';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, zodValidator } from '../../core/forms/zod-validator';
import { ButtonComponent } from '../../ui/button/button';
import { IconComponent } from '../../ui/icon/icon';
import { BrandMarkComponent, BrandWordmarkComponent } from '../../ui/brand/brand';
import { TextInputComponent } from '../../ui/text-input/text-input';
import { ToastService } from '../../ui/toast/toast.service';

@Component({
  selector: 'app-login', standalone: true,
  imports: [LanguageSwitchComponent, TranslatePipe, ReactiveFormsModule, ButtonComponent, IconComponent, BrandMarkComponent, BrandWordmarkComponent, TextInputComponent],
  templateUrl: './login.html', styleUrl: '../auth-layout.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class LoginComponent {
  readonly i18n = inject(I18nService);
  private readonly auth = inject(AuthService);
  private readonly api = inject(ApiClient);
  private readonly toasts = inject(ToastService);
  readonly passkeysAvailable = passkeysSupported();
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  readonly state = new ActionState();
  readonly errorFor = fieldError;
  readonly rules = grammarMessages;
  readonly challenge = signal<string | null>(null);
  readonly recovery = signal(false);
  readonly form = new FormGroup({
    email: new FormControl('', { nonNullable: true }), password: new FormControl('', { nonNullable: true }),
  }, { validators: zodValidator(LoginRequestSchema) });
  readonly factor = new FormGroup({
    code: new FormControl('', { nonNullable: true, validators: zodValidator(TotpCode) }),
    recoveryCode: new FormControl({ value: '', disabled: true }, { nonNullable: true, validators: zodValidator(RecoveryCode) }),
  });

  toggleRecovery(): void {
    this.recovery.update(value => !value);
    if (this.recovery()) { this.factor.controls.code.disable(); this.factor.controls.recoveryCode.enable(); }
    else { this.factor.controls.recoveryCode.disable(); this.factor.controls.code.enable(); }
    this.factor.reset();
  }
  restart(): void { this.challenge.set(null); this.factor.reset(); this.state.error.set(''); }
  submit(): Promise<void> {
    return this.state.run(async () => {
      const result = await this.auth.login(this.form.getRawValue());
      this.form.controls.password.reset();
      if (result.kind === 'totp') this.challenge.set(result.challengeId);
      else await this.finish();
    }, this.form);
  }
  verify(): Promise<void> {
    return this.state.run(async () => {
      const challengeId = this.challenge();
      if (!challengeId) return;
      await this.auth.verify(this.recovery() ? { challengeId, recoveryCode: this.factor.controls.recoveryCode.value } : { challengeId, code: this.factor.controls.code.value });
      this.factor.reset(); this.challenge.set(null);
      await this.finish();
    }, this.factor);
  }
  usePasskey(): Promise<void> {
    return this.state.run(async () => {
      const challenge = this.challenge();
      const options = challenge ? await factorPasskeyOptions(challenge) :
        await this.api.post('/auth/passkeys/login/options', PasskeyLoginOptionsSchema, undefined, { authRedirect: false }).catch((error: unknown) => {
          if (error instanceof ApiClientError && error.status === 403) {
            const message = 'Passkey sign-in is disabled. Use your password.';
            const toast = this.toasts.items().filter(item => item.message === error.message).at(-1);
            if (toast) this.toasts.dismiss(toast.id);
            this.toasts.show(message); throw new Error(message);
          }
          throw error;
        });
      const response = await authenticatePasskey(options);
      const session = await this.api.post('/auth/passkeys/login/verify', SessionInfoSchema, response, { authRedirect: false });
      this.auth.session.set(session); this.form.reset(); this.factor.reset(); this.challenge.set(null); await this.finish();
    });
  }
  private finish(): Promise<boolean> { return this.router.navigateByUrl(safeNext(this.route.snapshot.queryParamMap.get('next'))); }
}
