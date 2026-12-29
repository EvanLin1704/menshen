import type { Routes } from '@angular/router';

export const aiAssistantRoutes: Routes = [
  { path: '', data: { title: 'AI assistant' }, loadComponent: () => import('./ai-assistant').then(m => m.AiAssistantComponent) },
  { path: 'proposals/:id', data: { title: 'AI proposal' }, loadComponent: () => import('./proposal').then(m => m.ProposalComponent) },
];
