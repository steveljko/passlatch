<script lang="ts">
  // Appearance, and Clipboard and items.
  import { app } from '../../lib/app/app.svelte';
  import { applyTheme, prefs, savePrefs } from '../../lib/prefs/prefs.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import Switch from '../../lib/ui/Switch.svelte';

  let { section }: { section: 'appearance' | 'clipboard' } = $props();
</script>

{#if section === 'appearance'}
  <Card>
    <Row title="Theme" description="Saved on this device.">
      <Segmented label="Theme" bind:value={prefs.theme} onchange={() => (savePrefs(), applyTheme())} options={[{ value: 'light', label: 'Light', icon: 'sun' }, { value: 'dark', label: 'Dark', icon: 'moon' }, { value: 'auto', label: 'Auto', icon: 'monitor' }]} />
    </Row>
    <Row
      title="Show website icons"
      description={app.info?.features?.icons
        ? 'Your passlatch server fetches them, never your browser. The server learns the domain names of your sites; it still cannot read anything else in your vault.'
        : 'Turned off on this server (PASSLATCH_ICONS=false).'}
    >
      <Switch label="Show website icons" bind:checked={prefs.websiteIcons} disabled={!app.info?.features?.icons} onchange={savePrefs} />
    </Row>
    <Row title="Highlight weak and expired passwords" description="Badges in the sidebar and labels in the list.">
      <Switch label="Highlight weak and expired passwords" bind:checked={prefs.highlightWeak} onchange={savePrefs} />
    </Row>
  </Card>
{:else}
  <Card>
    <Row title="Clear copied secrets after" description="Clears the clipboard if it still holds what you copied.">
      <Segmented label="Clear copied secrets after" bind:value={prefs.clipboardClear} onchange={savePrefs} options={[{ value: 15, label: '15 s' }, { value: 30, label: '30 s' }, { value: 60, label: '1 min' }, { value: 0, label: 'Never' }]} />
    </Row>
    <Row title="Generate a password for new items" description="New items start with a generated password.">
      <Switch label="Generate a password for new items" bind:checked={prefs.generateForNew} onchange={savePrefs} />
    </Row>
  </Card>
{/if}
