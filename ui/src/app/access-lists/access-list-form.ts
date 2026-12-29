import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { Translation, TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormArray, FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { AccessListInputSchema, AccessListMutationResponseSchema, AccessListSchema, z } from '@npc/shared';
import type { AccessList } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { TabsComponent } from '../ui/tabs/tabs';
import type { TabItem } from '../ui/tabs/tabs';
import { AccessListChanges } from './access-list-changes';

const text = (value = '') => new FormControl(value, { nonNullable: true });
const authGroup = (username = '') => new FormGroup({ username: text(username), password: text() });
const clientGroup = (address = '', directive = 'allow') => new FormGroup({ address: text(address), directive: text(directive) });
export function createAccessListForm() {
  return new FormGroup({ name: text(), satisfyAny: new FormControl(false, { nonNullable: true }), passAuth: new FormControl(false, { nonNullable: true }), auth: new FormArray<ReturnType<typeof authGroup>>([]), clients: new FormArray<ReturnType<typeof clientGroup>>([]) });
}
type AccessFormValue = ReturnType<ReturnType<typeof createAccessListForm>['getRawValue']>;
export function accessFormSchema(existing: () => ReadonlySet<string>) {
  return z.unknown().transform((value): unknown => {
    const input = value as AccessFormValue;
    return { ...input, auth: input.auth.map(item => ({ username: item.username, ...(item.password === '' ? {} : { password: item.password }) })) };
  }).pipe(AccessListInputSchema).superRefine((input, context) => {
    input.auth.forEach((item, i) => {
      if (item.password === undefined && !existing().has(item.username)) context.addIssue({ code: 'custom', path: ['auth', i, 'password'], message: 'A password is required for a new username (10–128 characters).' });
    });
  });
}
type AccessTab = 'details' | 'users' | 'clients';

@Component({
  selector: 'app-access-list-form', standalone: true,
  imports: [TranslatePipe, ReactiveFormsModule, ApplyResultComponent, ButtonComponent, DialogComponent, FormErrorsComponent, IconComponent, TabsComponent],
  templateUrl: './access-list-form.html', styleUrl: './access-list-form.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AccessListFormComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly route = inject(ActivatedRoute); private readonly router = inject(Router);
  private readonly confirm = inject(ConfirmService); private readonly changes = inject(AccessListChanges);
  readonly id = signal<number | null>(this.route.snapshot.paramMap.has('id') ? Number(this.route.snapshot.paramMap.get('id')) : null);
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly loaded = signal(false); readonly editable = signal(false); readonly submitted = signal(false);
  readonly form = createAccessListForm(); readonly errorFor = fieldError;
  readonly tab = signal<AccessTab>('details');
  readonly dialog = viewChild(DialogComponent);
  private existing = new Set<string>(); readonly schema = accessFormSchema(() => this.existing);
  private readonly version = signal(0); private readonly savedName = signal('');
  readonly dialogTitle = computed((): TranslationKey => this.id() === null ? 'Add access list' : 'Edit access list');
  readonly subtitle = computed((): Translation => this.savedName() ? message('{name}', { name: this.savedName() }) : '');
  readonly tabs = computed((): TabItem[] => {
    this.version();
    const auth = this.form.controls.auth, clients = this.form.controls.clients;
    return [
      { id: 'details', label: 'Details (tab)', invalid: !!fieldError(this.form, 'name') },
      { id: 'users', label: 'Basic-auth users', count: auth.length || null, invalid: !!fieldError(this.form, 'auth') || auth.controls.some((_, i) => !!fieldError(this.form, `auth.${i}.username`) || !!fieldError(this.form, `auth.${i}.password`)) },
      { id: 'clients', label: 'Client addresses', count: clients.length || null, invalid: clients.controls.some((_, i) => !!fieldError(this.form, `clients.${i}.address`)) },
    ];
  });
  readonly canClose = async (): Promise<boolean> => {
    if (this.state.busy()) return false;
    if (!this.form.dirty || !this.editable()) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'Your changes to this access list are not saved.', confirmLabel: 'Discard changes' });
  };
  private abandoned = false;
  constructor() {
    watchForm(this.form);
    this.form.events.subscribe(() => this.version.update(value => value + 1));
    this.form.setValidators(zodValidator(this.schema)); this.form.updateValueAndValidity();
    void this.load();
  }
  load(): Promise<void> { return this.loading.run(async () => {
    const list = this.id() === null ? null : await this.api.get(`/access-lists/${this.id()}`, AccessListSchema);
    if (list) this.populate(list);
    this.editable.set(list ? this.permissions.canEdit(list) : this.permissions.writable());
    if (!this.editable()) this.form.disable(); this.loaded.set(true);
  }); }
  private populate(list: AccessList): void {
    this.existing = new Set(list.auth.map(item => item.username)); this.savedName.set(list.name);
    this.form.controls.auth.clear(); list.auth.forEach(item => this.form.controls.auth.push(authGroup(item.username)));
    this.form.controls.clients.clear(); list.clients.forEach(item => this.form.controls.clients.push(clientGroup(item.address, item.directive)));
    this.form.patchValue({ name: list.name, satisfyAny: list.satisfyAny, passAuth: list.passAuth }); this.form.updateValueAndValidity(); this.form.markAsPristine();
  }
  isExisting(username: string): boolean { return this.existing.has(username); }
  addUser(): void { if (this.editable() && this.form.controls.auth.length < 1000) { this.form.controls.auth.push(authGroup()); this.form.controls.auth.markAsDirty(); this.focus(`auth-username-${this.form.controls.auth.length - 1}`); } }
  removeUser(index: number): void { if (this.editable()) { this.form.controls.auth.removeAt(index); this.form.controls.auth.markAsDirty(); } }
  addClient(): void { if (this.editable() && this.form.controls.clients.length < 1000) { this.form.controls.clients.push(clientGroup()); this.form.controls.clients.markAsDirty(); this.focus(`client-address-${this.form.controls.clients.length - 1}`); } }
  removeClient(index: number): void { if (this.editable()) { this.form.controls.clients.removeAt(index); this.form.controls.clients.markAsDirty(); } }
  moveClient(index: number, direction: number): void {
    const clients = this.form.controls.clients, target = index + direction;
    if (!this.editable() || target < 0 || target >= clients.length) return;
    const client = clients.at(index); clients.removeAt(index); clients.insert(target, client); clients.markAsDirty();
  }
  private focus(id: string): void { setTimeout(() => document.getElementById(id)?.focus()); }
  save(): Promise<void> {
    if (!this.editable()) return Promise.resolve();
    this.submitted.set(true);
    if (this.form.invalid) {
      this.form.markAllAsTouched(); this.version.update(value => value + 1);
      const first = this.tabs().find(tab => tab.invalid);
      if (first) this.tab.set(first.id as AccessTab);
      return Promise.resolve();
    }
    return this.state.run(async () => {
      const body = this.schema.parse(this.form.getRawValue());
      const result = this.id() === null ? await this.api.post('/access-lists', AccessListMutationResponseSchema, body) : await this.api.patch(`/access-lists/${this.id()}`, AccessListMutationResponseSchema, body);
      this.state.report(result.apply); this.id.set(result.item.id); this.populate(result.item); this.changes.saved(result.item);
      if (result.apply.status !== 'failed' && result.apply.status !== 'rolled_back' && !this.abandoned) this.dialog()?.close();
    }, this.form);
  }
  closed(): void { this.abandoned = true; void this.router.navigate(['/access-lists']); }
}
