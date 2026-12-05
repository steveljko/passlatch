import { ApiError } from '../../lib/api/client';
import { WrongCredentials } from '../../lib/app/account';
import { session } from './session.svelte';

/** A sentence for the person, from any error the sign-in or vault throws. */
export async function message(err: unknown): Promise<string> {
  if (err instanceof WrongCredentials) return err.message;
  if (err instanceof ApiError) {
    if (err.isNetwork) return session.diagnose();
    if (err.status === 429) return 'Too many attempts. Wait a minute and try again.';
    if (err.code === 'totp_invalid' || (err.status === 401 && err.code === 'unauthorized')) return 'That code is not right. Use the current code from your authenticator app.';
    if (err.status === 423) return 'The server is not set up yet. Open it in a browser tab first.';
    return err.message;
  }
  return err instanceof Error ? `Something went wrong: ${err.message}` : 'Something went wrong.';
}
