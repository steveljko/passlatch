import { ApiError } from '../../lib/api/client';
import { WrongCredentials } from '../../lib/app/account';

/** A sentence for the person, from any error the sign-in or vault throws. */
export function message(err: unknown): string {
  if (err instanceof WrongCredentials) return err.message;
  if (err instanceof ApiError) {
    if (err.isNetwork) return 'Cannot reach your passlatch server. Check that it is running and the address under Settings.';
    if (err.status === 429) return 'Too many attempts. Wait a minute and try again.';
    if (err.code === 'totp_invalid' || (err.status === 401 && err.code === 'unauthorized')) return 'That code is not right. Use the current code from your authenticator app.';
    if (err.status === 423) return 'The server is not set up yet. Open it in a browser tab first.';
    return err.message;
  }
  if (err instanceof TypeError) return 'Cannot reach your passlatch server. Check that it is running and the address under Settings.';
  return err instanceof Error ? err.message : 'Something went wrong.';
}
