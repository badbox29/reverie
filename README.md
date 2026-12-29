# Reverie

Catch a memory before it slips away. Opening Reverie shows one of your memories, chosen at random, filling the screen in a color of its own. Add new ones in a few words, and share them with people you choose.

**[Try the demo](https://badbox29.github.io/reverie)**. Choose **Continue as a guest** and everything stays in your browser.

No build tools, no npm, no framework: static files on GitHub Pages and a Cloudflare Worker.

## How it works

- **The front screen** shows a random memory. New ones come first, then the ones you've gone longest without seeing. Tap for another.
- **Add a Memory**: type up to 280 characters, tick anyone you want to share it with, save. If you close it by accident, your words are still there next time.
- **Remember** lists everything: yours, and what others have shared with you. Open one to edit, share or delete it.
- **Deleting is a slow fade.** A deleted memory leaves the front screen at once and pales in the list over 30 days, then it's gone. **Hold on to it** brings it back; **Forget now** skips the wait.
- **Color** comes from the memory itself, so it never changes, and it's the same for the person you share it with. Settings → Look can limit the set to light or deep colors.
- **Home screen**: install it from Chrome's menu (**Add to Home screen**). Long-press the icon for an **Add a Memory** shortcut. It opens and saves with no signal, and syncs later.

### Sharing

1. Settings → **People** → **Create invite link**, and send it privately. It works once and expires after 7 days.
2. They open it, create an account (your Worker URL is filled in for them) and tap **Connect**.
3. You each appear under **Share with** when adding or editing a memory.

The other person gets their own copy. Your edits reach it. If you delete yours, they keep theirs. Memories arrive when they next open the app, or within about five minutes if it's already open.

### Notifications (optional)

If the Worker has an [ntfy](https://ntfy.sh) server, Settings → **Alerts** can notify you when someone shares a memory or accepts your invite. Everyone turns it on for themselves, and each account gets its own random topic. On Android, **Open in ntfy** subscribes in one tap.

Notifications say "Karen shared a memory with you", never the memory itself. Turn off **Show who it's from** and they say "Someone" instead. Edits don't notify, and several memories shared at once send a single notification.

### Accounts

- **Guest**: everything stays in this browser. No Worker URL, no sync, no sharing. Creating an account later brings your memories along.
- **Token**: copy it from Settings to sign in on another device.
- **Google**: from the start, or as a one-way upgrade from a token. Your connections with people carry over.

Token and Google accounts also have a **passphrase** that encrypts everything. You enter it once per device. **If you forget it, the synced copy can't be recovered.**

## Files

```
reverie/
├── index.html
├── css/styles.css
├── js/
│   ├── auth.js              # Auth module (guest / token / Google)
│   ├── people.js            # Invites, connections, sharing, notifications
│   └── app.js               # Screens, fading, merge and sync
├── icons/
├── manifest.webmanifest     # Lets it install to a home screen
├── sw.js                    # Opens with no signal
└── worker/worker.js         # Cloudflare Worker (deploy separately)
```

## Setup

### 1. Create the Worker

1. In [dash.cloudflare.com](https://dash.cloudflare.com), open **Workers & Pages** → **Create** → **Create Worker**. Name it `reverie-worker` and **Deploy**.
2. **Edit code**, replace everything with the contents of `worker/worker.js`, and **Deploy**. Note the URL.

### 2. Create the KV namespace

1. **Workers & Pages → KV → Create a namespace**, e.g. `reverie-kv`.
2. Worker → **Settings → Bindings → Add → KV Namespace**. Variable name exactly `REVERIE_KV`, pick the namespace, **Deploy**.

### 3. Set the variables

Worker → **Settings → Variables and Secrets**:

| Variable | Type | Value |
|---|---|---|
| `ALLOWED_ORIGINS` | Text | `https://badbox29.github.io` |
| `GOOGLE_CLIENT_ID` | Text | Your Google OAuth client ID (only needed for Google sign-in) |
| `NTFY_SERVER` | Text | *Optional.* Your ntfy server, e.g. `https://ntfy.example.com`. Must be `https://` and reachable from the internet. Leave it out for no notifications |
| `NTFY_TOKEN` | Secret | *Optional.* ntfy access token, if your server needs one to publish |

On an ntfy server with access control, the token's user needs **write** access to `reverie-*`, and each person's own ntfy login needs **read** access to it.

For Google sign-in, create an **OAuth client ID** of type **Web application** in [Google Cloud Console](https://console.cloud.google.com/apis/credentials), or reuse one you already have. Its **Authorized JavaScript origins** must include `https://badbox29.github.io`. No redirect URIs are needed. If your Google app is still in testing, add the other person's address as a test user.

### 4. Publish the site

1. On GitHub, create a repo named `reverie`, then **Add file → Upload files** and drag in everything from this folder.
2. **Settings → Pages**: deploy from `main`, root folder.
3. Open `https://badbox29.github.io/reverie/`.

### 5. First run

Choose **No — start fresh**, add your name and Worker URL, then **Use Token** or **Link Google Account**, and choose a passphrase.

## Security

- Memories, names and connections are encrypted in the browser (AES-256-GCM, with the key wrapped by your passphrase using PBKDF2, 600,000 rounds). The Worker refuses to store an unencrypted document.
- Each account has its own key pair. A shared memory is locked with a key only the two people can derive (ECDH P-256).
- An invite's key sits after the `#` in the link, which browsers don't send to any server. Anyone who gets the link first can use it, so send it privately, and cancel it under People if it goes astray.
- **What the Worker can see:** account ids, sizes and times, and which ids are connected and send to each other. Not what's in them or who they are, though a Google account's id is its Google account number.
- **With notifications on,** the Worker also stores your ntfy topic, and the names of people you're connected to if **Show who it's from** is on. Your ntfy server sees the notification text.
- **What this doesn't protect against:** someone using your unlocked device, or tampered app code.
- Backups are plain text.

`HMAC_SALT` must match in `worker/worker.js` and `js/app.js` and never change after deployment.

## Updating

When you change a file, bump `?v=` in `index.html` and in `SHELL` in `sw.js`, and the `CACHE` name.

## Limits

Cloudflare's free plan allows 1,000 KV writes and 1,000 list operations a day. A sync with nothing new does one list and no writes, and an open tab syncs every five minutes. KV can take up to a minute to show a change in another location, so a shared memory may lag slightly.
