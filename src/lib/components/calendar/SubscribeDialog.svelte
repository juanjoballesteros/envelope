<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { api } from '../../api';
  import type { PrivateCalendarChoice } from '../../api';
  import { t } from '../../i18n';
  import { Spinner } from '../../icons';
  import { cal } from '../../stores/calendar.svelte';
  import { errorMessage, toasts } from '../../stores/toasts.svelte';
  import { modal } from '../../actions/modal';

  /** Subscribing to a calendar published at an address (holidays, sports, school, team calendars). */
  let { initial = '', privateInitially = false, onclose, onPrivateAdded }: {
    initial?: string;
    privateInitially?: boolean;
    onclose: () => void;
    onPrivateAdded?: () => void;
  } = $props();

  let url = $state(untrack(() => initial));
  let privateDav = $state(untrack(() => privateInitially));
  let username = $state('');
  let password = $state('');
  let choices = $state<PrivateCalendarChoice[] | null>(null);
  let selected = $state<string[]>([]);
  let busy = $state(false);
  let failure = $state<string | null>(null);
  let input: HTMLInputElement | undefined = $state();
  onMount(() => input?.focus());

  function close() {
    if (privateDav && busy) return;
    password = '';
    onclose();
  }

  async function subscribe() {
    if (!url.trim() || busy || (privateDav && (!username.trim() || !password || (choices && !selected.length)))) return;
    busy = true;
    failure = null;
    try {
      if (privateDav) {
        if (!choices) {
          choices = await api.calendar.privateDiscover(url.trim(), username.trim(), password);
          selected = choices.map((choice) => choice.href);
          return;
        }
        await api.calendar.privateAdd(url.trim(), username.trim(), password, [...selected]);
        password = '';
      } else {
        const added = await api.calendar.subscribe(url.trim());
        toasts.show(t('calendar.subscribe.subscribed', { name: added.name }), { kind: 'success' });
      }
      await cal.loadCalendars();
      cal.load();
      if (privateDav) onPrivateAdded?.();
      onclose();
    } catch (e) {
      failure = errorMessage(e);
    } finally {
      busy = false;
    }
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    } else if (e.key === 'Enter' && e.target instanceof HTMLInputElement && e.target.type !== 'checkbox') {
      e.preventDefault();
      subscribe();
    }
  }
</script>

<div class="backdrop" role="presentation" onclick={close}>
  <div class="dialog" role="dialog" aria-label={t('calendar.subscribe.title')} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={key} use:modal>
    <h3>{t('calendar.subscribe.title')}</h3>
    {#if !initial && !privateInitially}
      <label class="field">
        <select class="input" aria-label={t('calendar.subscribe.title')} bind:value={privateDav} disabled={busy} onchange={() => { choices = null; failure = null; password = ''; }}>
          <option value={false}>{t('calendar.private.feed')}</option>
          <option value={true}>{t('calendar.private.title')}</option>
        </select>
      </label>
    {/if}
    <p>{t(privateDav ? 'calendar.private.description' : 'calendar.subscribe.description')}</p>
    {#if choices}
      <div class="choices">
        {#each choices as choice (choice.href)}
          <label><input type="checkbox" bind:group={selected} value={choice.href} disabled={busy} /> {choice.name}{choice.readOnly ? ` · ${t('calendar.private.readOnly')}` : ''}</label>
        {/each}
      </div>
    {:else}
      <input bind:this={input} class="input" aria-label={t('calendar.private.url')} placeholder={privateDav ? 'https://caldav.example.com' : t('calendar.subscribe.urlPlaceholder')} bind:value={url} spellcheck="false" disabled={busy} />
      {#if privateDav}
        <label class="field">{t('calendar.private.login')}<input class="input" autocomplete="username" spellcheck="false" bind:value={username} disabled={busy} /></label>
        <label class="field">{t('calendar.private.password')}<input class="input" type="password" autocomplete="current-password" bind:value={password} disabled={busy} /></label>
      {/if}
    {/if}
    {#if failure}<p class="failure">{failure}</p>{/if}
    <footer>
      <button class="btn" disabled={privateDav && busy} onclick={close}>{t('common.cancel')}</button>
      {#if choices}<button class="btn" disabled={busy} onclick={() => { choices = null; failure = null; }}>{t('calendar.private.back')}</button>{/if}
      <button class="btn primary" disabled={!url.trim() || busy || (privateDav && (!username.trim() || !password || (!!choices && !selected.length)))} onclick={subscribe}>
        {#if busy}<span class="spin"><Spinner size={14} /></span>{/if}{t(privateDav && !choices ? 'calendar.private.connect' : 'calendar.subscribe.subscribe')}
      </button>
    </footer>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 1400;
    background: var(--overlay);
    display: grid;
    place-items: center;
    animation: fade-in var(--dur-fast);
  }
  .dialog {
    width: min(440px, calc(100vw - 32px));
    padding: 20px;
    border-radius: var(--r-xl);
    background: var(--bg-elevated);
    box-shadow: var(--shadow-lg);
    animation: pop-in var(--dur) var(--ease-out);
  }
  h3 {
    margin: 0 0 6px;
    font-size: var(--text-lg);
    font-weight: 600;
  }
  p {
    margin: 0 0 14px;
    color: var(--text-2);
    font-size: var(--text-sm);
    line-height: 1.5;
  }
  .failure {
    margin: 10px 0 0;
    color: var(--red);
  }
  .field, .choices { display: grid; gap: 6px; margin: 10px 0; }
  .choices { max-height: 45vh; overflow: auto; }
  footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 16px;
  }
  .spin {
    display: inline-grid;
    animation: spin 1s linear infinite;
  }
</style>
