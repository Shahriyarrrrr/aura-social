# AURA — run it locally

    npm install
    npm run dev      # http://localhost:5173

Then `npm run build` for a production bundle in `dist/`.

## What's in here

    src/Aura.jsx           the whole app — one file
    src/storage-shim.js    backs window.storage with localStorage outside Claude
    src/main.jsx           entry; imports the shim BEFORE Aura
    src/index.css          Tailwind v4
    vite.config.js         React + Tailwind plugins, host: true for phone testing

## Camera notes

The browser only exposes `getUserMedia` on a secure origin. `localhost` counts as
secure, so the desktop camera works with no extra setup.

To test on your phone, run `npm run dev` (it already binds to your LAN) and open
`http://<your-computer-ip>:5173` — this will **not** get camera access, because a
plain-http LAN address is not a secure origin. Two ways around it:

    npx vite --https                      # self-signed cert, accept the warning
    npx localtunnel --port 5173           # or ngrok / cloudflared — gives you https

If the camera is blocked, AURA falls back to a file picker and still applies filters.

## Where the data lives

Everything is in `localStorage` under the `aura::` prefix, and the vault
(`aura2:vault:<handle>`) is AES-GCM ciphertext — open DevTools and look at it,
you should see nothing readable. Clearing site data wipes your account.

When you move to a backend, replace the four methods in `storage-shim.js` with
fetch calls. `Aura.jsx` never touches storage directly.
