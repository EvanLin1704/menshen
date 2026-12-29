import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../../core/i18n/i18n';
import type { TranslationKey } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { UserCreateSchema, UserPageSchema, UserSchema, UserUpdateSchema, grammarMessages } from '@npc/shared';
import type { Role, User } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { AuthService } from '../../core/api/auth.service';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, zodValidator } from '../../core/forms/zod-validator';
import { watchForm } from '../../hosts/form-errors';
import { BadgeComponent } from '../../ui/badge/badge';
import { ButtonComponent } from '../../ui/button/button';
import { ConfirmService } from '../../ui/confirm/confirm';
import { DataTableComponent } from '../../ui/data-table/data-table';
import { DialogComponent } from '../../ui/dialog/dialog';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';
import { PaginationComponent } from '../../ui/pagination/pagination';
import { ToastService } from '../../ui/toast/toast.service';
import { initials, roleLabels, roleTones } from './user-display';

const roleChoices: readonly { readonly value: Role; readonly label: TranslationKey; readonly hint: TranslationKey }[] = [
  { value: 'viewer', label: 'Viewer', hint: 'Reads everything, changes nothing.' },
  { value: 'operator', label: 'Operator', hint: 'Manages their own hosts, access lists and certificates.' },
  { value: 'admin', label: 'Administrator', hint: 'Full access, including users, settings and backups.' },
];

@Component({
  selector: 'app-users', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './users.html', styleUrl: './users.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class UsersComponent {
  readonly i18n = inject(I18nService);
  readonly heading = { title: 'Users', description: 'Who can sign in, and what each person may change.' } as const satisfies Record<string, TranslationKey>;
  private readonly api = inject(ApiClient);
  private readonly auth = inject(AuthService);
  private readonly confirm = inject(ConfirmService);
  private readonly toasts = inject(ToastService);
  readonly state = new ActionState();
  readonly actions = new ActionState();
  readonly loading = new ActionState();
  readonly items = signal<User[]>([]); readonly total = signal(0); readonly page = signal(1);
  readonly query = signal('');
  readonly editing = signal<User | null>(null);
  readonly submitted = signal(false);
  readonly editor = viewChild.required<DialogComponent>('editor');
  readonly errorFor = fieldError;
  readonly rules = grammarMessages;
  readonly roleChoices = roleChoices; readonly roleLabels = roleLabels; readonly roleTones = roleTones; readonly initials = initials;
  readonly currentId = computed(() => this.auth.session.user()?.id ?? null);
  readonly filtered = computed(() => {
    const query = this.query().trim().toLowerCase();
    return query ? this.items().filter(user => `${user.name} ${user.email} ${user.role}`.toLowerCase().includes(query)) : this.items();
  });
  readonly editorTitle = computed((): TranslationKey => this.editing() ? 'Edit user' : 'Add user');
  readonly form = new FormGroup({
    email: new FormControl('', { nonNullable: true }), name: new FormControl('', { nonNullable: true }),
    password: new FormControl('', { nonNullable: true }), role: new FormControl<Role>('viewer', { nonNullable: true }),
    isDisabled: new FormControl(false, { nonNullable: true }),
  }, { validators: zodValidator(UserCreateSchema) });
  readonly canClose = async (): Promise<boolean> => {
    if (this.state.busy()) return false;
    if (!this.form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'Your changes to this user are not saved.', confirmLabel: 'Discard changes' });
  };
  constructor() { watchForm(this.form); void this.load(); }
  load(page = this.page()): Promise<void> {
    return this.loading.run(async () => {
      const result = await this.api.get(`/users?page=${page}&perPage=50`, UserPageSchema);
      this.items.set(result.items); this.total.set(result.total); this.page.set(result.page);
    });
  }
  edit(user: User | null): void {
    this.editing.set(user); this.state.error.set(''); this.submitted.set(false);
    this.form.reset({ email: user?.email ?? '', name: user?.name ?? '', role: user?.role ?? 'viewer', isDisabled: user?.isDisabled ?? false, password: '' });
    if (user) this.form.controls.password.disable(); else this.form.controls.password.enable();
    this.form.setValidators(zodValidator(user ? UserUpdateSchema : UserCreateSchema));
    this.form.updateValueAndValidity();
    this.editor().show();
  }
  save(): Promise<void> {
    this.submitted.set(true);
    return this.state.run(async () => {
      const user = this.editing();
      if (user) {
        const { email, name, role, isDisabled } = this.form.getRawValue();
        await this.api.patch(`/users/${user.id}`, UserSchema, { email, name, role, isDisabled });
        if (user.id === this.auth.session.user()?.id) await this.auth.refresh();
        this.toasts.show(message('Saved {name}.', { name }), 'success');
      } else {
        const created = await this.api.post('/users', UserSchema, UserCreateSchema.parse(this.form.getRawValue()));
        this.toasts.show(message('Added {name}.', { name: created.name }), 'success');
      }
      this.form.markAsPristine(); this.editor().close();
      await this.load();
    }, this.form);
  }
  closed(): void {
    this.form.reset(); this.editing.set(null); this.submitted.set(false);
  }
  async remove(user: User): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete user', message: message('Delete {value1} ({value2})? This revokes their credentials and cannot be undone.', { value1: user.name, value2: user.email }), confirmLabel: 'Delete user' })) return;
    await this.actions.run(async () => {
      await this.api.delete(`/users/${user.id}`);
      this.toasts.show(message('Deleted {name}.', { name: user.name }), 'success');
      await this.load(this.items().length === 1 ? Math.max(1, this.page() - 1) : this.page());
    });
  }
  toggleDisabled(user: User): Promise<void> {
    return this.actions.run(async () => {
      const updated = await this.api.patch(`/users/${user.id}`, UserSchema, { isDisabled: !user.isDisabled });
      this.items.update(items => items.map(item => item.id === updated.id ? updated : item));
      this.toasts.show(message(updated.isDisabled ? '{name} can no longer sign in.' : '{name} can sign in again.', { name: updated.name }), 'success');
    });
  }
  lastSeen(user: User): string { return user.lastLoginAt ? this.i18n.relative(user.lastLoginAt) : ''; }
}
