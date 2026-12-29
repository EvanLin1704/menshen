import type { Message, Translation } from '../core/i18n/i18n';
import { LanguageSwitchComponent } from '../core/i18n/language-switch';
import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, signal } from '@angular/core';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { filter, map } from 'rxjs';
import { ProposalCount } from '../ai-assistant/proposal-count';
import { AuthService } from '../core/api/auth.service';
import { ActionState } from '../core/forms/action-state';
import { navigationFor } from './navigation';
import type { NavigationEntry } from './navigation';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { BrandMarkComponent, BrandWordmarkComponent } from '../ui/brand/brand';
import { ThemeService } from './theme.service';
import { ConfirmComponent, ConfirmService } from '../ui/confirm/confirm';

@Component({
  selector: 'app-shell', standalone: true,
  imports: [LanguageSwitchComponent, TranslatePipe, RouterOutlet, RouterLink, RouterLinkActive, ButtonComponent, IconComponent, BrandMarkComponent, BrandWordmarkComponent, ConfirmComponent],
  templateUrl: './shell.html', styleUrl: './shell.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(document:click)': 'closeMenus($event)', '(window:focus)': 'proposals.refresh()' },
})
export class ShellComponent {
  readonly i18n = inject(I18nService);
  readonly confirmation = inject(ConfirmService);
  readonly theme = inject(ThemeService);
  readonly collapsed = signal(false);
  readonly auth = inject(AuthService);
  readonly proposals = inject(ProposalCount);
  readonly signout = new ActionState();
  readonly entries = computed(() => navigationFor(this.auth.session.role()));
  private readonly router = inject(Router);
  private readonly navigation = toSignal(this.router.events.pipe(filter(event => event instanceof NavigationEnd), map(event => event.urlAfterRedirects)), { initialValue: this.router.url });
  readonly title = computed(() => {
    this.navigation();
    let route = this.router.routerState.snapshot.root;
    while (route.firstChild !== null) route = route.firstChild;
    const title: unknown = route.data['title'];
    return typeof title === 'string' || (title && typeof title === 'object' && 'key' in title && 'params' in title) ? title as Translation : 'Dashboard';
  });

  readonly group = computed(() => {
    const url = this.navigation().split(/[?#]/)[0] ?? '';
    const match = [...this.entries()].filter(entry => url === entry.path || url.startsWith(entry.path + '/')).sort((a, b) => b.path.length - a.path.length)[0];
    return match && match.group !== 'WORKSPACE' ? match.group : null;
  });
  readonly initials = computed(() => {
    const name = this.auth.session.user()?.name.trim() ?? '';
    const words = name.split(/\s+/).filter(Boolean);
    return (words.length > 1 ? (words[0]?.[0] ?? '') + (words[1]?.[0] ?? '') : [...name].slice(0, 2).join('')).toUpperCase() || '?';
  });
  private readonly host = inject(ElementRef<HTMLElement>);

  constructor() {
    this.router.events.pipe(filter(event => event instanceof NavigationEnd), takeUntilDestroyed()).subscribe(() => void this.proposals.refresh());
  }

  waiting(entry: NavigationEntry): number { return entry.path === '/ai-assistant' ? this.proposals.open() : 0; }
  entryLabel(entry: NavigationEntry): Message {
    const count = this.waiting(entry);
    return count ? message('AI assistant, proposals awaiting approval: {count}', { count }) : message(entry.label);
  }
  closeMenus(event: MouseEvent): void {
    for (const menu of (this.host.nativeElement as HTMLElement).querySelectorAll('details.user-menu[open]')) {
      if (!(event.target instanceof Node) || !menu.contains(event.target)) menu.removeAttribute('open');
    }
  }

  navigateByKey(event: KeyboardEvent): void {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || !(event.currentTarget instanceof HTMLElement)) return;
    const links = Array.from(event.currentTarget.querySelectorAll('a'));
    const active = links.findIndex(link => link === event.target);
    if (active < 0) return;
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? links.length - 1 : (active + (event.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length;
    event.preventDefault();
    links.at(next)?.focus();
  }
}
