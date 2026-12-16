# Authenticator for Alfred

Double-click Authenticator.alfredworkflow and import it into Alfred with Powerpack. Built for Apple silicon running macOS 14 or newer. The app is locally signed and has no network dependency.

## Balanced mode

Type `auth` and press Return on Unlock Authenticator. Use Touch ID or your Mac login password in the system prompt. Reopen Alfred and enter your command. The session lasts five minutes from authentication. Searches and clipboard actions do not extend it. Use `auth c lock` and press Return to lock sooner. The helper also listens for screen lock, sleep and session-switch notifications. Finish imports within the window or unlock and scan again.

The helper reads account secrets from Keychain once after authentication and holds them in memory until the session ends. It computes codes on demand once per 30-second period. The helper sorts accounts when loaded and waits for incoming requests without polling. Each countdown tick uses one verified connection and reuses cached values. Only visible code results refresh every second. Locked, empty, command and removal views refresh on input. Syncing or editing accounts can require additional Keychain access. Saved edits refresh the helper. For external Keychain changes, lock and unlock again.

The app enforces the five-minute window. The login Keychain item and its access list are unchanged. Older copies with existing Keychain permission can still read it. Replace the old workflow and avoid running older builds. During an unlocked session, other processes in your login can invoke the executable to obtain codes.

## First sync

1. Enable Continuity Camera on your iPhone. Use the same Apple Account as the Mac, enable Bluetooth and Wi-Fi, then lock the phone and place it in landscape near the Mac. USB also works.
2. On Android in Google Authenticator choose Transfer accounts → Export accounts. Choose the accounts you want on your Mac. Keep the export private. Anyone with the QR images can generate codes.
3. Type `auth c sync` in Alfred and press Return. Allow camera access for Auth Scanner. It prefers Continuity Camera and otherwise uses an available camera. Show each QR code to the camera. The scanner closes when the batch is complete.
4. Review the list before saving. An exact account name match with changed credentials replaces the local key on confirmation. Give different accounts distinct labels. Renames create new entries. Missing accounts stay on the Mac. Unsupported entries such as counter-based HOTP are skipped.

Repeat after account changes. This is a local import with no Google sign-in or automatic cloud sync. Keep your phone and recovery methods. Verify codes before relying on the Mac.

## Commands

- `auth c` lists commands. Type a prefix like `auth c sy` to narrow the menu. Use Tab on Remove to choose an account. Only a separate `c` opens the menu. Searches like `auth cloud` and `auth sync` still search account names.

- `auth` lists codes with a countdown. `auth git` filters by provider or account.
- Return copies a freshly calculated code. Command-Return also sends Command-V to the active app. Allow Accessibility access for Auth Scanner if prompted. Until allowed, paste manually.
- `auth c add` accepts a Base32 setup key in a secure field for standard 6-digit SHA-1 codes. Never type secrets into Alfred.
- `auth c remove name` selects a local account for removal with confirmation.
- `auth c settings` toggles clipboard clearing after 30 seconds. The helper shares one timer across copies and preserves newer clipboard contents. If you lock before the timer fires, the helper releases the accounts and closes the session before finishing cleanup. If the helper is unavailable during the handoff, the copy action handles cleanup locally.

## Privacy and development

Account data is stored in the login Keychain under local.momo.alfred.auth. Rebuilding the ad-hoc signed binary may cause another Keychain access prompt. Removing the workflow leaves the Keychain item intact. Codes appear in Alfred results and may be visible in its debugger. Clipboard managers may ignore transient and concealed markers. Keeping passwords and codes on one Mac increases the impact of a compromised session.

Run `make test` and `make build` with Xcode Command Line Tools and Python 3 installed. The tests use synthetic keys in memory. The package contains only the workflow plist and app.

## Downloads and releases

In GitHub Releases, download `Authenticator.alfredworkflow` and its `.sha256` file from the same release. From the download directory, run `shasum -a 256 -c Authenticator.alfredworkflow.sha256` before importing. The package is ad hoc signed and has no Apple notarization.

Pull requests, pushes to `main`, and manual runs build and test on Apple silicon. Download the **Authenticator** artifact from the Actions run for a preview build. Preview artifacts expire after 14 days.

To publish a stable release, set `VERSION` to the desired major.minor.patch version and increment `CFBundleVersion` in `build.py` for each new build. Merge the changes, confirm CI passes, then run these commands from a clean, up-to-date `main`.

```sh
tag="v$(cat VERSION)"
git tag -a "$tag" -m "Authenticator $tag"
git push origin "$tag"
```

The tag must match the committed version. Actions tests the tagged commit and publishes the package, SHA-256 checksum, and generated release notes with the built-in GitHub token. Use a new version for corrections to a published release.
