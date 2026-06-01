# PhishGuard

PhishGuard is a small Chrome Manifest V3 extension for Gmail. It asks you to verify external links before opening them.

It runs only on `https://mail.google.com/*`. It does not send URLs anywhere, does not use analytics, and does not load remote scripts.

## What It Does

- Intercepts external links clicked inside Gmail.
- Shows the decoded destination URL before navigation.
- Highlights the destination hostname.
- Shows sender context when Gmail exposes it in the page.
- Warns about suspicious link traits:
  - Punycode domains
  - IP address hosts
  - Non-HTTPS links
  - Suspicious TLDs
  - Many subdomains
  - Visible link text that appears to show a different domain
- Lets you trust exact hostnames in Gmail.
- Supports opening links in the same tab or a new tab.

## Install In Chrome Developer Mode

1. Download the release zip from the latest GitHub release.
2. Unzip it to a folder on your computer.
3. Open Chrome and go to `chrome://extensions`.
4. Turn on **Developer mode**.
5. Click **Load unpacked**.
6. Select the unzipped PhishGuard folder.
7. Open Gmail at `https://mail.google.com/`.
8. Click an external link to confirm the prompt appears.

To update later, download the newer release zip, unzip it, replace the old folder, then click **Reload** on the PhishGuard card in `chrome://extensions`.

## Options

Open the extension options page to:

- Open links in a new tab.
- Always show the full URL.
- Remove trusted domains.
- Reset all settings.

## Permissions

PhishGuard uses minimal permissions:

- `storage`: saves trusted domains and options.
- `https://mail.google.com/*`: runs only inside Gmail.

## Development

No build step is required.

```sh
node --check src/content.js
node --check src/options.js
python3 -m json.tool manifest.json >/dev/null
```

## Release Packaging

Publishing a GitHub release runs `.github/workflows/release.yml`.

The workflow creates and uploads a zip containing only:

- `manifest.json`
- `src/content.js`
- `src/modal.css`
- `src/options.html`
- `src/options.js`
- `icons/icon16.png`
- `icons/icon48.png`
- `icons/icon128.png`
