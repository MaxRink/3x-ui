import { screen, waitFor } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';

vi.mock('@/utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/utils')>();
  return {
    ...actual,
    HttpUtil: { ...actual.HttpUtil, post: vi.fn(async () => ({ success: true, obj: false })) },
  };
});

afterEach(() => {
  delete window.X_UI_OIDC;
  window.history.replaceState(null, '', '/');
  vi.resetModules();
});

// The page reads window.X_UI_OIDC and the query string once, when its module loads.
async function renderLogin(mode: Window['X_UI_OIDC'], search = '') {
  window.X_UI_OIDC = mode;
  window.history.replaceState(null, '', '/' + search);
  const { default: LoginPage } = await import('@/pages/login/LoginPage');
  const { renderWithProviders } = await import('./test-utils');
  const view = renderWithProviders(<LoginPage />);
  await waitFor(() => expect(view.container.querySelector('.login-form')).not.toBeNull());
  return view;
}

test('without OIDC the page shows only the password form', async () => {
  const view = await renderLogin(undefined);
  expect(view.container.querySelector('.login-oidc')).toBeNull();
  expect(view.container.querySelector('.login-form')?.hasAttribute('hidden')).toBe(false);
});

test('SSO-only mode hides the password form and links the SSO button to the start route', async () => {
  const view = await renderLogin('only');
  expect(screen.getByRole('link', { name: /Sign in with SSO/ }).getAttribute('href')).toBe(
    'login/oidc',
  );
  expect(view.container.querySelector('.login-form')?.hasAttribute('hidden')).toBe(true);
});

test('?local brings the password form back in SSO-only mode', async () => {
  const view = await renderLogin('only', '?local');
  expect(view.container.querySelector('.login-oidc')).not.toBeNull();
  expect(view.container.querySelector('.login-form')?.hasAttribute('hidden')).toBe(false);
});
