# nostr-release-kit

Publish and verify Android app releases announced as Nostr kind 30063 events, and check for and install updates (of the app itself and of sibling apps from a pinned catalog). The APK lives on a Blossom server; the signed event names it by SHA-256, size and signing certificate. Three parts: a Rust crate (rules plus `Updater` and `Catalog` state machines), an Android Java half, and a Node publisher. Needs: Rust (git dependency), Android and Java for the updater, Node.js for the publish script. Internet to Nostr relays and a blob host; a Nostr key to publish. No money. There is no update server and nothing installs silently: the last step is always the person's tap in Android's install prompt.

## Build & Test

| Command | Purpose |
|---------|---------|
| `cargo test --all-features` | Rust tests |
| `cd tools && npm ci` | Install the publisher's dependencies (Node 22+) |
| `cd tools && node --test` | Publisher tests (also `npm test` in `tools/`) |
| `javac` and `java` host-JDK tests | `ApkCheckTest` and `RedirectRuleTest`; exact commands are in `android/README.md` |

No CI workflow exists. The README documents no separate lint or typecheck command. The publisher itself (`node publish-release.mjs ...`) needs `aapt2` and `apksigner`; use `--dry-run` for anything but a real release, which needs the owner's key and authorisation.

## Structure

```
src/        lib.rs, release.rs (parse and judge), catalog.rs, config.rs, updater.rs, fetch.rs, installer.rs, android.rs (feature), testing.rs (feature)
android/    java/ (Updater, ApkCheck, RedirectRule, UpdateReceiver), test/, README.md
tools/      publish-release.mjs, release-helpers.mjs, bunker-signer.mjs (NIP-46 signing) and their tests, fake-bunker.mjs (test support), package.json
vectors/    Shared vectors read by Rust, Java and Node tests
docs/       integrating.md
```

## Conventions

- British English in prose and comments.
- Each rule has one definition in `vectors/` and several implementations (Rust, Java, Node). Change a rule in all three together.
- The kit opens no sockets itself; the app's `ReleaseFetcher` does, when asked.
- The Rust crate stays UI-neutral.
- `nostr` is pinned with `=`; keep it exact.

## Key Files

| File | Purpose |
|------|---------|
| `src/release.rs` | `parse_release` and `judge`: event validation and update decision |
| `src/updater.rs` | `Updater` state machine and view |
| `src/catalog.rs` | Sibling-app catalog trust rules |
| `android/java/dev/forgesworn/release/ApkCheck.java`, `RedirectRule.java` | Package, certificate and redirect checks |
| `tools/publish-release.mjs` | Upload, mirror verification, sign and announce |
| `tools/bunker-signer.mjs` | NIP-46 (bunker) client: release key stays on a remote signer such as Heartwood |
| `vectors/*` | Shared vectors (APK checks, URLs, version codes, publisher event) |
| `docs/integrating.md` | Integration guide |

## Common Pitfalls

- The `testing` cargo feature (staging methods such as `demo_offer`, which swaps the pinned release key) must never be enabled in a shipped build. Enabling it with `target_os = "android"` is a `compile_error!`.
- Release keys are pinned in the app; rotation means shipping a new APK by hand. Never put a real key, key file or secret in the repo, tests or logs. Tests use throwaway keys; the publisher refuses a key file readable by group or others.
- Do not relax the trust rules: pinned key, channel `d` tag, canonical Blossom URLs, hash and size, a single matching signing certificate, matching package, higher `version_code`.
- Release `url` tags and download redirects follow different rules; do not merge them.
- Do not run the publisher against real relays or mirrors without `--dry-run` unless the task is an authorised release.
- Do not edit vector expected values to make a change pass.
