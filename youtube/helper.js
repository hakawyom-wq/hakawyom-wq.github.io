// The helper of this page (index.html). It works inside the browser of the person who signs in, as a so-called service worker: what Google sends to this address ends here,
// and the server of this website never sees it. Google sends it as a form, so it doesn't stand in any address either. It stays installed, so that a late second answer ends here too.
// There is no secret in this file.
'use strict';
const DASHBOARD = 'https://claude.ai/artifact/NkK2kkczXvhSrrtT18eft1#g-', GOOGLE = 'https://accounts.google.com/o/oauth2/v2/auth?', HERE = new URL('./', location.href).href;          // the only three places this helper knows. The first one is private
const ALLOW = ['upload', 'readonly'].map((x) => `https://www.googleapis.com/auth/youtube.${x}`), LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('fetch', (e) => { const asked = e.request; if (asked.mode === 'navigate' && (asked.method === 'POST' || new URL(asked.url).search)) e.respondWith(pass(asked).catch(() => Response.redirect(`${HERE}#again`, 303))); });

async function pass(asked) {
  const form = asked.method === 'POST', said = new URLSearchParams(form ? await asked.text() : new URL(asked.url).search), say = (name) => said.get(name) ?? '', box = await caches.open('sign-in');
  if (form && said.has('lock')) {          // the beginning. It comes from this page itself in the same way as Google's answer later, so it also proves that this browser can do it
    const [client, challenge, state, lock] = ['client', 'challenge', 'state', 'lock'].map(say);
    if (!/^[\w-]{10,100}\.apps\.googleusercontent\.com$/.test(client) || ![challenge, state, lock].every((x) => /^[\w-]{43}$/.test(x))) return Response.redirect(HERE, 303);
    await box.put('try', new Response(JSON.stringify({ state, lock, at: Date.now() })));
    return Response.redirect(GOOGLE + new URLSearchParams({ client_id: client, redirect_uri: HERE, response_type: 'code', response_mode: 'form_post', scope: ALLOW.join(' '), code_challenge: challenge, code_challenge_method: 'S256', state, access_type: 'offline', prompt: 'select_account consent' }), 303);
  }
  const began = await (await box.match('try'))?.json();
  if (!began || say('state') !== began.state || Date.now() - began.at > 60 * 60e3) return Response.redirect(`${HERE}#again`, 303);          // it does not belong to the sign-in that began here
  await caches.delete('sign-in');          // every sign-in counts once
  const word = say('code').replaceAll('/', '~'), boxes = say('scope').split(' ');
  const why = !form ? 'odd' : say('error') ? (say('error') === 'access_denied' ? 'denied' : 'refused') : said.has('scope') && !ALLOW.every((x) => boxes.includes(x)) ? 'boxes' : !/^[\w.~-]{1,79}$/.test(word) ? 'odd' : '';
  return Response.redirect(DASHBOARD + await seal(why ? `~no~${why}` : `~ok~${word}`, began.lock), 303);
}

/** Only the dashboard that began this sign-in can open this. A key is agreed with its public half (X25519), used for this one answer and forgotten at once. Numbers made from it move
    every letter. The dashboard's address takes 128 letters, and only these: "g-", 43 for the public half of this key, 4 that say what it is, and the rest for Google's word. */
async function seal(text, lock) {
  const { subtle } = crypto, X = { name: 'X25519' }, mine = await subtle.generateKey(X, false, ['deriveBits']), theirs = await subtle.importKey('raw', Uint8Array.from(atob(lock.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0)), X, false, []);
  const key = new Uint8Array(await subtle.deriveBits({ ...X, public: theirs }, mine.privateKey, 256)), numbers = (await Promise.all([0, 1, 2].map((n) => subtle.digest('SHA-512', Uint8Array.of(n, ...key))))).flatMap((d) => [...new Uint16Array(d)]);
  const half = btoa(String.fromCharCode(...new Uint8Array(await subtle.exportKey('raw', mine.publicKey)))).replaceAll('+', '-').replaceAll('/', '_').replace('=', '');
  return half + [...text].map((c, i) => LETTERS[(LETTERS.indexOf(c) + numbers[i]) % 66]).join('');
}
