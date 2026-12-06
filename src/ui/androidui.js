import { h, clear, icon } from './dom.js';
import { actions, toast, put } from './common.js';
import * as droid from '../platform/android-extra.js';

// ---------- Android: autofill in other apps ----------
export function autofillSection(chk) {
  const state = h('div', { class: 'row gap wrap' }, h('span', { class: 'muted small' }, 'Checking…'));
  const refresh = () => droid.status(true).then((st) => {
    clear(state);
    if (!st.autofillSupported) return put(state, h('span', { class: 'muted small' }, 'Autofill needs Android 8 or newer.'));
    put(state,
      st.autofillEnabled
        ? h('span', { class: 'pill ok' }, icon('check', 13), 'MXPass is your autofill service')
        : h('span', { class: 'pill' }, 'Not your autofill service yet'),
      h('button', { class: 'btn small', onclick: () => droid.openAutofillSettings().catch((e) => toast(e?.message || String(e), 'error')) },
        st.autofillEnabled ? 'Android autofill settings' : 'Turn on in Android settings'));
  });
  refresh();
  // Coming back from Android's settings screen: show the new state.
  const onVis = () => {
    if (!state.isConnected) return document.removeEventListener('visibilitychange', onVis);
    if (document.visibilityState === 'visible') refresh();
  };
  document.addEventListener('visibilitychange', onVis);
  return [
    h('h3', { class: 'sec-title' }, 'Autofill in other apps'),
    h('p', { class: 'muted small' }, 'Fill usernames and passwords into apps and browsers. Logins are offered only while a vault is unlocked here, straight from this phone\'s memory; locking MXPass clears them. Nothing is saved or sent anywhere.'),
    state,
    chk('androidAutofill', 'Offer logins from unlocked vaults', () => actions.autofillSync?.()),
    h('p', { class: 'muted small' }, 'Matches websites by address and apps by an "androidapp://…" URL or AndroidApp field (KeePassDX style). For anything else, tap "Choose from MXPass…" once and MXPass remembers your pick for that app.'),
    h('div', { class: 'row gap wrap' }, h('button', { class: 'btn small', onclick: async () => { await droid.forgetAutofillApps(); toast('Remembered app picks cleared', 'ok'); } }, 'Forget remembered app picks')),
  ];
}

