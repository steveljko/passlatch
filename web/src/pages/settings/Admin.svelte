<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, call, type Schemas } from '../../lib/api/client';
  import { app } from '../../lib/app/app.svelte';
  import { copyText } from '../../lib/app/clipboard';
  import Card from '../../lib/ui/Card.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Menu from '../../lib/ui/Menu.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';

  type AdminUser = Schemas['User'] & { mfaEnabled?: boolean; mfaMethods?: string[] };
  const factors = (u: AdminUser) => (u.mfaMethods ?? (u.mfaEnabled ? ['passkey'] : [])).map((m) => (m === 'totp' ? ' · authenticator app' : ' · passkey')).join('');
  let users = $state<AdminUser[]>([]);
  let invites = $state<Schemas['Invite'][]>([]);
  let events = $state<Schemas['AuditEvent'][]>([]);
  let policy = $state<'open' | 'invite' | 'closed'>('invite');
  let menuFor = $state<string | null>(null);
  let inviteOpen = $state(false);
  let inviteEmail = $state('');
  let link = $state<string | null>(null);
  let confirmDel = $state<AdminUser | null>(null);
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  const emailOf = (id?: string) => users.find((u) => u.id === id)?.email ?? id?.slice(0, 8) ?? '';

  onMount(load);
  async function load() {
    const [u, i, s, a] = await Promise.all([
      call(api.GET('/admin/users')).catch(() => ({ users: [] })),
      call(api.GET('/admin/invites')).catch(() => ({ invites: [] })),
      call(api.GET('/admin/settings')).catch(() => null),
      call(api.GET('/admin/audit', { params: { query: { limit: 100 } } })).catch(() => ({ events: [] })),
    ]);
    users = u.users ?? [];
    invites = i.invites ?? [];
    if (s) policy = s.signupPolicy;
    events = a.events ?? [];
  }

  // Changes to accounts and settings need a recent sign-in: when the
  // server asks for one, confirm the master password and try again.
  let reauthOpen = $state(false);
  let reauthPw = $state('');
  let reauthError = $state<string | null>(null);
  let reauthBusy = $state(false);
  let reauthDone: ((ok: boolean) => void) | null = null;

  function askPassword(): Promise<boolean> {
    reauthPw = '';
    reauthError = null;
    reauthOpen = true;
    return new Promise((resolve) => (reauthDone = resolve));
  }

  async function confirmReauth(e: SubmitEvent) {
    e.preventDefault();
    reauthBusy = true;
    reauthError = null;
    try {
      await app.reauth(reauthPw);
      reauthOpen = false;
      reauthDone?.(true);
      reauthDone = null;
    } catch (err) {
      reauthError = err instanceof Error ? err.message : 'That did not work';
    } finally {
      reauthBusy = false;
      reauthPw = '';
    }
  }

  function cancelReauth() {
    reauthOpen = false;
    reauthDone?.(false);
    reauthDone = null;
  }

  /** Run fn; if the server wants a fresh sign-in, ask for it and run fn again. */
  async function fresh<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err) {
      if (!(err instanceof ApiError && err.code === 'reauth_required')) throw err;
      if (!(await askPassword())) throw new Error('Cancelled', { cause: err });
      return fn();
    }
  }

  async function act(fn: () => Promise<unknown>, done: string) {
    menuFor = null;
    try {
      await fresh(fn);
      toast.show(done);
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'That did not work');
    }
    await load();
  }

  async function setPolicy(p: typeof policy) {
    await act(() => call(api.PUT('/admin/settings', { body: { signupPolicy: p } })), 'Sign-up policy saved');
    if (app.info) app.info = { ...app.info, signupPolicy: p };
  }

  async function invite(e: SubmitEvent) {
    e.preventDefault();
    try {
      const r = await fresh(() => call(api.POST('/admin/invites', { body: { email: inviteEmail.trim().toLowerCase() } })));
      const q = new URLSearchParams({ invite: r.token!, email: r.invite!.email! });
      link = `${app.info?.publicUrl || location.origin}/?${q.toString()}`;
      await load();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Could not create the invite');
    }
  }
</script>

<Card title="Users">
  {#each users as u (u.id)}
    <Row title={u.email ?? ''} description={`${u.role === 'admin' ? 'Admin' : 'Member'} · ${u.status === 'disabled' ? 'Disabled' : 'Active'}${factors(u)} · joined ${u.createdAt ? fmt.format(new Date(u.createdAt)) : ''}`}>
      {#if u.id !== app.user?.id}
        <div class="rel">
          <button class="icon-btn" aria-label={`Actions for ${u.email}`} onclick={() => (menuFor = menuFor === u.id ? null : u.id!)}><Icon name="more" /></button>
          <Menu open={menuFor === u.id} align="right" label="User actions">
            {#if u.status === 'active'}
              <button role="menuitem" onclick={() => act(() => call(api.PATCH('/admin/users/{id}', { params: { path: { id: u.id! } }, body: { status: 'disabled' } })), 'User disabled')}><Icon name="lock" size={16} /> Disable</button>
            {:else}
              <button role="menuitem" onclick={() => act(() => call(api.PATCH('/admin/users/{id}', { params: { path: { id: u.id! } }, body: { status: 'active' } })), 'User enabled')}><Icon name="check" size={16} /> Enable</button>
            {/if}
            <button role="menuitem" onclick={() => act(() => call(api.PATCH('/admin/users/{id}', { params: { path: { id: u.id! } }, body: { role: u.role === 'admin' ? 'user' : 'admin' } })), 'Role changed')}><Icon name="shield" size={16} /> {u.role === 'admin' ? 'Make member' : 'Make admin'}</button>
            {#if u.mfaEnabled}
              <button role="menuitem" onclick={() => act(() => call(api.POST('/admin/users/{id}/reset-mfa', { params: { path: { id: u.id! } } })), 'Second factors removed')}><Icon name="fingerprint" size={16} /> Reset second factors</button>
            {/if}
            <hr />
            <button role="menuitem" onclick={() => ((menuFor = null), (confirmDel = u))}><Icon name="trash" size={16} /> Delete</button>
          </Menu>
        </div>
      {:else}
        <span class="muted small">You</span>
      {/if}
    </Row>
  {/each}
</Card>

<Card title="Invites">
  {#each invites.filter((i) => !i.usedAt) as i (i.id)}
    <Row title={i.email ?? ''} description={`Expires ${i.expiresAt ? fmt.format(new Date(i.expiresAt)) : ''}`}>
      <button class="btn btn-ghost" onclick={() => act(() => call(api.DELETE('/admin/invites/{id}', { params: { path: { id: i.id! } } })), 'Invite revoked')}>Revoke</button>
    </Row>
  {/each}
  <Row title="Invite someone">
    <button class="btn btn-secondary" onclick={() => ((inviteOpen = true), (link = null), (inviteEmail = ''))}><Icon name="mail" size={15} /> Invite</button>
  </Row>
</Card>

<Card title="Sign-up policy">
  <Row title="Who can create an account">
    <Segmented label="Sign-up policy" bind:value={policy} onchange={setPolicy} options={[{ value: 'invite', label: 'Invite only' }, { value: 'open', label: 'Anyone' }, { value: 'closed', label: 'Nobody' }]} />
  </Row>
</Card>

<Card title="Audit log">
  <ol class="audit">
    {#each events as e (e.id)}
      <li><span class="mono">{e.action}</span><span>{emailOf(e.userId)}{e.targetUserId ? ` → ${emailOf(e.targetUserId)}` : ''}</span><span class="muted">{e.at ? fmt.format(new Date(e.at)) : ''}</span></li>
    {:else}
      <li class="muted">No events yet.</li>
    {/each}
  </ol>
</Card>

<Modal bind:open={inviteOpen} title="Invite someone">
  {#if link}
    <p class="muted">One-time link for {inviteEmail}.</p>
    <div class="link-box mono">{link}</div>
  {:else}
    <form id="invf" onsubmit={invite} class="f">
      <label class="label" for="inv">Email</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="inv" class="input" type="email" bind:value={inviteEmail} autofocus required />
    </form>
  {/if}
  {#snippet footer()}
    {#if link}
      <button class="btn btn-primary" onclick={() => copyText(link!, 'Invite link copied', false)}><Icon name="copy" size={15} /> Copy link</button>
    {:else}
      <button class="btn btn-secondary" onclick={() => (inviteOpen = false)}>Cancel</button>
      <button class="btn btn-primary" type="submit" form="invf" disabled={!inviteEmail}>Create invite</button>
    {/if}
  {/snippet}
</Modal>

<Modal open={reauthOpen} title="Confirm it’s you" onclose={cancelReauth}>
  <form id="reauthf" onsubmit={confirmReauth} class="f">
    <p class="muted">Changing accounts and server settings needs your master password again.</p>
    <!-- svelte-ignore a11y_autofocus -->
    <input class="input" type="password" bind:value={reauthPw} aria-label="Master password" placeholder="Master password" autocomplete="current-password" autofocus required />
    {#if reauthError}<p class="error-text" role="alert">{reauthError}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={cancelReauth}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="reauthf" disabled={!reauthPw || reauthBusy}>{reauthBusy ? 'Checking…' : 'Continue'}</button>
  {/snippet}
</Modal>

<Modal open={!!confirmDel} title="Delete this account?" onclose={() => (confirmDel = null)}>
  <p class="muted">This can’t be undone.</p>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (confirmDel = null)}>Cancel</button>
    <button
      class="btn btn-danger"
      onclick={() => {
        const u = confirmDel!;
        confirmDel = null;
        void act(() => call(api.DELETE('/admin/users/{id}', { params: { path: { id: u.id! } } })), 'Account deleted');
      }}>Delete</button
    >
  {/snippet}
</Modal>

<style>
  .rel {
    position: relative;
  }
  .small {
    font-size: 12px;
  }
  .audit {
    list-style: none;
    margin: 0;
    padding: 0 0 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 12px;
  }
  .audit li {
    display: grid;
    grid-template-columns: 150px 1fr auto;
    gap: 10px;
  }
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .link-box {
    margin-top: 10px;
    padding: 12px 14px;
    border-radius: 14px;
    background: var(--surface-2);
    font-size: 12px;
    word-break: break-all;
  }
</style>
