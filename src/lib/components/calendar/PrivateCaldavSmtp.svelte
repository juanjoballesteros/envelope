<script lang="ts">
  import { untrack } from 'svelte';
  import { api } from '../../api';
  import type { PrivateCaldav, PrivateSmtp, ServerConfig } from '../../api';
  import { modal } from '../../actions/modal';
  import { t } from '../../i18n';
  import { cal } from '../../stores/calendar.svelte';
  import { mail } from '../../stores/mail.svelte';
  import { errorMessage, toasts } from '../../stores/toasts.svelte';

  let { source, onclose }: { source: PrivateCaldav; onclose: () => void } = $props();
  const current = untrack(() => source.smtp);
  let email = $state(untrack(() => source.email ?? ''));
  let mode = $state(current?.kind ?? 'none');
  let accountId = $state(current?.kind === 'account' ? current.accountId : 0);
  let server = $state<ServerConfig>(current?.kind === 'server'
    ? { ...current.server }
    : { host: '', port: 587, security: 'startTls', username: '' });
  let senderName = $state(current?.kind === 'server' ? current.senderName ?? '' : '');
  let sentAccountId = $state(current?.kind === 'server' ? current.sentAccountId ?? null : null);
  let password = $state('');
  let busy = $state(false);
  let failure = $state<string | null>(null);
  const accounts = $derived(mail.accounts.filter((account) =>
    account.enabled && (account.kind === 'imap' || account.kind === 'gmail')
      && account.config?.smtp && account.config.smtp.security !== 'none'
      && account.email.toLowerCase() === email.trim().toLowerCase()));
  const sentAccounts = $derived(mail.accounts.filter((account) =>
    account.enabled && (account.kind === 'imap' || account.kind === 'gmail') && account.config?.imap));

  function close() {
    if (busy) return;
    password = '';
    onclose();
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    failure = null;
    try {
      const config: PrivateSmtp | null = mode === 'account' ? { kind: 'account', accountId }
        : mode === 'server' ? { kind: 'server', server: $state.snapshot(server), senderName: senderName.trim() || null, sentAccountId } : null;
      await api.calendar.privateSmtp(source.id, config, password || null, email.trim());
      password = '';
      await cal.loadCalendars();
      toasts.show(t('calendar.private.smtpSaved'), { kind: 'success' });
      onclose();
    } catch (e) {
      failure = errorMessage(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="backdrop" role="presentation" onclick={close}>
  <div class="dialog" role="dialog" aria-label={t('calendar.private.smtp')} tabindex="-1" use:modal
    onclick={(e) => e.stopPropagation()} onkeydown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } }}>
    <h3>{t('calendar.private.smtp')}</h3>
    <form onsubmit={save}>
      <label>{t('calendar.private.email')}<input class="input" type="email" bind:value={email} required={mode !== 'none'} disabled={busy} /></label>
      <label>{t('calendar.private.delivery')}
        <select class="input" bind:value={mode} disabled={busy}>
          <option value="none">{t('calendar.private.noSmtp')}</option>
          <option value="account" disabled={!accounts.length}>{t('calendar.private.useAccount')}</option>
          <option value="server">{t('calendar.private.useServer')}</option>
        </select>
      </label>
      {#if mode === 'account'}
        <label>{t('calendar.private.useAccount')}
          <select class="input" bind:value={accountId} disabled={busy}>
            <option value={0} disabled>{t('calendar.private.chooseAccount')}</option>
            {#each accounts as account (account.id)}
              <option value={account.id}>{account.label ?? account.email}</option>
            {/each}
          </select>
        </label>
      {:else if mode === 'server'}
        <label>{t('calendar.private.senderName')}<input class="input" autocomplete="name" bind:value={senderName} disabled={busy} /></label>
        <label>{t('calendar.private.host')}<input class="input" required bind:value={server.host} spellcheck="false" disabled={busy} /></label>
        <div class="pair">
          <label>{t('calendar.private.port')}<input class="input" type="number" required min="1" max="65535" bind:value={server.port} disabled={busy} /></label>
          <label>{t('calendar.private.security')}
            <select class="input" bind:value={server.security} disabled={busy}>
              <option value="startTls">STARTTLS</option><option value="tls">TLS</option>
            </select>
          </label>
        </div>
        <label>{t('calendar.private.username')}<input class="input" bind:value={server.username} placeholder={email} autocomplete="username" disabled={busy} /></label>
        <label>{t('calendar.private.smtpPassword')}<input class="input" type="password" required={current?.kind !== 'server'} autocomplete="current-password" bind:value={password} disabled={busy} /></label>
        {#if sentAccounts.length || sentAccountId != null}
          <label>{t('accountSettings.sentCopy')}
            <select class="input" bind:value={sentAccountId} disabled={busy}>
              <option value={null}>{t('common.none')}</option>
              {#each sentAccounts as account (account.id)}
                <option value={account.id}>{account.label ?? account.email}</option>
              {/each}
            </select>
          </label>
        {/if}
      {/if}
      {#if failure}<p class="failure" role="alert">{failure}</p>{/if}
      <footer>
        <button type="button" class="btn" disabled={busy} onclick={close}>{t('common.cancel')}</button>
        <button class="btn primary" disabled={busy || (mode === 'account' && !accounts.some((account) => account.id === accountId))}>
          {t(mode === 'none' ? 'common.save' : 'calendar.private.testAndSave')}
        </button>
      </footer>
    </form>
  </div>
</div>

<style>
  .backdrop { position: fixed; inset: 0; z-index: 1450; background: var(--overlay); display: grid; place-items: center; }
  .dialog { width: min(440px, calc(100vw - 32px)); max-height: calc(100vh - 32px); overflow: auto; padding: 20px; border-radius: var(--r-xl); background: var(--bg-elevated); box-shadow: var(--shadow-lg); }
  h3 { margin: 0; font-size: var(--text-lg); }
  form, label { display: grid; gap: 6px; }
  form { gap: 10px; }
  .pair { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .failure { color: var(--red); }
  footer { display: flex; justify-content: flex-end; gap: 8px; }
</style>
