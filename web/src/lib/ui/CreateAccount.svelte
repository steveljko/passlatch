<script lang="ts">
  // Shared by setup and sign-up: master password (with guidance), then the
  // Secret Key and Emergency Kit, confirmed by typing 4 of its characters.
  import type { NewAccount } from '../app/account';
  import { emergencyKitPdf } from '../crypto/kit';
  import { charAt, confirmationPositions } from '../crypto/secretkey';
  import { estimateStrength } from '../crypto/strength';
  import Icon from './Icon.svelte';
  import StrengthBar from './StrengthBar.svelte';

  let {
    email = $bindable(''),
    emailFixed = false,
    serverUrl,
    create,
    done,
  }: {
    email: string;
    emailFixed?: boolean;
    serverUrl: string;
    create: (email: string, password: string) => Promise<NewAccount>;
    done: (email: string, password: string, account: NewAccount) => Promise<void>;
  } = $props();

  let step = $state<'password' | 'kit'>('password');
  let password = $state('');
  let confirm = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);
  let account = $state.raw<NewAccount | null>(null);
  let downloaded = $state(false);
  const positions = confirmationPositions();
  let typed = $state(['', '', '', '']);

  const strength = $derived(estimateStrength(password));
  const confirmed = $derived(!!account && positions.every((p, i) => typed[i]!.trim().toUpperCase() === charAt(account!.formattedSecretKey, p)));

  async function submitPassword(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (!/^\S+@\S+\.\S+$/.test(email.trim())) return void (error = 'Enter a valid email address.');
    if (strength.score < 2) return void (error = 'Choose a stronger master password. ' + (strength.tips[0] ?? ''));
    if (password !== confirm) return void (error = 'The two passwords don’t match.');
    busy = true;
    try {
      account = await create(email, password);
      step = 'kit';
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not create the account.';
    } finally {
      busy = false;
    }
  }

  function download() {
    const pdf = emergencyKitPdf({ email: email.trim().toLowerCase(), serverUrl, secretKey: account!.formattedSecretKey });
    const url = URL.createObjectURL(new Blob([pdf as BlobPart], { type: 'application/pdf' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'passlatch-emergency-kit.pdf';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    downloaded = true;
  }

  async function finish() {
    busy = true;
    error = null;
    try {
      await done(email, password, account!);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Could not sign in.';
      busy = false;
    }
  }
</script>

{#if step === 'password'}
  <form class="card" onsubmit={submitPassword} novalidate>
    <label class="label" for="ca-email">Email</label>
    <input id="ca-email" class="input" type="email" autocomplete="username" bind:value={email} readonly={emailFixed} required />
    <label class="label" for="ca-pw">Master password</label>
    <input id="ca-pw" class="input" type="password" autocomplete="new-password" bind:value={password} required />
    <StrengthBar {password} showLabel />
    <ul class="tips muted">
      {#if password && strength.tips.length}
        {#each strength.tips as t (t)}<li>{t}</li>{/each}
      {:else}
        <li>Use four or more random words, or 14+ mixed characters.</li>
        <li>It must be one you can remember: it can’t be reset.</li>
      {/if}
    </ul>
    <label class="label" for="ca-pw2">Confirm master password</label>
    <input id="ca-pw2" class="input" type="password" autocomplete="new-password" bind:value={confirm} required />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn btn-primary btn-lg" type="submit" disabled={busy}>{busy ? 'Creating keys…' : 'Create account'}</button>
    <p class="fine muted">Your keys are generated on this device. The server receives only encrypted data.</p>
  </form>
{:else if account}
  <div class="card">
    <div class="eyebrow">Your Secret Key</div>
    <output class="sk mono">{account.formattedSecretKey}</output>
    <p class="muted">You need the Secret Key and your master password to sign in on a new device. Save your Emergency Kit now: if you lose both, nobody can recover your vault.</p>
    <button class="btn btn-secondary btn-lg" type="button" onclick={download}><Icon name="download" size={16} /> Download Emergency Kit (PDF)</button>
    <fieldset disabled={!downloaded}>
      <legend class="label">To confirm you saved it, type these characters of your Secret Key</legend>
      <div class="confirm">
        {#each positions as p, i (p)}
          <label>
            <span class="muted">#{p}</span>
            <input class="input mono" maxlength="1" bind:value={typed[i]} aria-label={`Character ${p} of the Secret Key`} autocomplete="off" />
          </label>
        {/each}
      </div>
    </fieldset>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn btn-primary btn-lg" type="button" disabled={!confirmed || busy} onclick={finish}>{busy ? 'Signing in…' : 'Continue to your vault'}</button>
  </div>
{/if}

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 22px 24px 24px;
    border-radius: 24px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  .tips {
    margin: 0;
    padding-left: 18px;
    font-size: 12px;
  }
  .fine {
    font-size: 12px;
    text-align: center;
  }
  .sk {
    display: block;
    padding: 14px 16px;
    border-radius: 14px;
    background: var(--surface-2);
    font-size: 16px;
    text-align: center;
    word-break: break-all;
  }
  fieldset {
    border: 0;
    padding: 0;
    margin: 6px 0 0;
  }
  fieldset:disabled {
    opacity: 0.5;
  }
  .confirm {
    display: flex;
    gap: 10px;
  }
  .confirm label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 12px;
    align-items: center;
  }
  .confirm input {
    width: 48px;
    text-align: center;
    padding: 0;
    text-transform: uppercase;
  }
</style>
