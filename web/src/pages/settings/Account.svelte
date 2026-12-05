<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, call, type Schemas } from '../../lib/api/client';
  import { WrongCredentials } from '../../lib/app/account';
  import { app } from '../../lib/app/app.svelte';
  import { estimateStrength } from '../../lib/crypto/strength';
  import Card from '../../lib/ui/Card.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import StrengthBar from '../../lib/ui/StrengthBar.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { vault } from '../../lib/vault/store.svelte';

  let name = $state(vault.meta.displayName ?? '');
  let sessions = $state<Schemas['SessionSummary'][]>([]);
  let pwOpen = $state(false);
  let current = $state('');
  let next = $state('');
  let next2 = $state('');
  let delOpen = $state(false);
  let delPw = $state('');
  let delConfirm = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

  onMount(load);
  async function load() {
    sessions = (await call(api.GET('/sessions')).catch(() => ({ sessions: [] }))).sessions ?? [];
  }

  async function saveName() {
    if (name === (vault.meta.displayName ?? '')) return;
    await vault.saveMeta({ ...vault.meta, displayName: name.trim() || undefined }).then(() => toast.show('Name saved'), () => toast.show('Could not save'));
  }

  async function changePw(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (estimateStrength(next).score < 2) return void (error = 'Choose a stronger master password.');
    if (next !== next2) return void (error = 'The new passwords don’t match.');
    busy = true;
    try {
      await app.changePassword(current, next);
      pwOpen = false;
      current = next = next2 = '';
      toast.show('Master password changed. Other sessions were signed out.');
      void load();
    } catch (err) {
      error = err instanceof WrongCredentials ? 'Your current master password is wrong.' : err instanceof Error ? err.message : 'Could not change it.';
    } finally {
      busy = false;
    }
  }

  async function revoke(id: string) {
    await call(api.DELETE('/sessions/{id}', { params: { path: { id } } })).catch(() => toast.show('Could not sign it out'));
    await load();
  }
  async function revokeOthers() {
    const r = await call(api.POST('/sessions/revoke-others')).catch(() => null);
    toast.show(r ? `Signed out ${r.revoked ?? 0} other session${r.revoked === 1 ? '' : 's'}` : 'Could not sign out other sessions');
    await load();
  }

  async function del(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    busy = true;
    try {
      await app.deleteAccount(delPw);
    } catch (err) {
      error = err instanceof WrongCredentials ? 'That master password is wrong.' : err instanceof ApiError && err.code === 'last_admin' ? 'You are the only admin. Make someone else an admin first.' : err instanceof Error ? err.message : 'Could not delete the account.';
      busy = false;
    }
  }
</script>

<Card>
  <Row title="Name" description="Shown in the sidebar. Stored encrypted in your vault.">
    <input class="input name" bind:value={name} onblur={saveName} onkeydown={(e) => e.key === 'Enter' && saveName()} aria-label="Name" />
  </Row>
  <Row title="Email" description="Used to sign in."><span class="muted">{app.user?.email}</span></Row>
  <Row title="Master password" description="Re-wraps your vault key. Items are not re-encrypted.">
    <button class="btn btn-secondary" onclick={() => ((pwOpen = true), (error = null))}>Change</button>
  </Row>
</Card>

<Card title="Active sessions">
  {#each sessions as s (s.id)}
    <Row title={(s.deviceName || 'Unknown device') + (s.current ? ' · this device' : '')} description={`${s.ip ?? ''} · last active ${s.lastSeenAt ? fmt.format(new Date(s.lastSeenAt)) : ''}`}>
      {#if !s.current}<button class="btn btn-ghost" onclick={() => revoke(s.id!)}>Sign out</button>{/if}
    </Row>
  {/each}
  <Row title="Sign out everywhere else" description="Ends every session except this one.">
    <button class="btn btn-secondary" onclick={revokeOthers} disabled={sessions.length < 2}>Sign out others</button>
  </Row>
</Card>

{#if app.multi}
  <Card title="Danger zone" danger>
    <Row title="Delete account" description="Deletes your account and every item you own, for everyone it is shared with. This cannot be undone.">
      <button class="btn btn-danger" onclick={() => ((delOpen = true), (error = null))}>Delete account</button>
    </Row>
  </Card>
{/if}

<Modal bind:open={pwOpen} title="Change master password">
  <form id="pwf" class="f" onsubmit={changePw}>
    <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email} tabindex="-1" aria-hidden="true" readonly />
    <label class="label" for="cur">Current master password</label>
    <input id="cur" class="input" type="password" autocomplete="current-password" bind:value={current} />
    <label class="label" for="nw">New master password</label>
    <input id="nw" class="input" type="password" autocomplete="new-password" bind:value={next} />
    <StrengthBar password={next} showLabel />
    <label class="label" for="nw2">Confirm new master password</label>
    <input id="nw2" class="input" type="password" autocomplete="new-password" bind:value={next2} />
    <p class="muted small">Your Secret Key stays the same, so your Emergency Kit is still valid. Other devices will need the new password.</p>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (pwOpen = false)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="pwf" disabled={busy || !current || !next}>{busy ? 'Changing…' : 'Change password'}</button>
  {/snippet}
</Modal>

<Modal bind:open={delOpen} title="Delete your account?">
  <form id="delf" class="f" onsubmit={del}>
    <p class="muted">All items you own are deleted for everyone. Items shared with you stay with their owners.</p>
    <label class="label" for="dpw">Master password</label>
    <input id="dpw" class="input" type="password" autocomplete="current-password" bind:value={delPw} />
    <label class="label" for="dc">Type <strong>delete</strong> to confirm</label>
    <input id="dc" class="input" bind:value={delConfirm} autocomplete="off" />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (delOpen = false)}>Cancel</button>
    <button class="btn btn-danger" type="submit" form="delf" disabled={busy || delConfirm !== 'delete' || !delPw}>Delete account</button>
  {/snippet}
</Modal>

<style>
  .name {
    width: 220px;
  }
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .small {
    font-size: 12px;
  }
</style>
