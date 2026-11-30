import { render } from '@testing-library/react';
import { App } from '../App';
import { createQueryClient } from '../session/queryClient';
import { mockFetch, type MockRoutes } from './fetchMock';

export const SIGNED_IN = {
  setupRequired: false,
  authenticated: true,
  username: 'admin',
  rememberAvailable: true,
  lanTrusted: false,
};
export const SIGNED_OUT = {
  setupRequired: false,
  authenticated: false,
  username: '',
  rememberAvailable: true,
  lanTrusted: false,
};
export const NEEDS_SETUP = {
  setupRequired: true,
  authenticated: false,
  username: '',
  rememberAvailable: true,
  lanTrusted: false,
};

export function renderApp(routes: MockRoutes, path = '/') {
  window.history.replaceState(null, '', path);
  const fetchMock = mockFetch(routes);
  const queryClient = createQueryClient();
  render(<App queryClient={queryClient} />);
  return { fetchMock, queryClient };
}
