# Repository Guidelines

## Project Structure

- `Sources/main.swift` routes Alfred queries and actions. `Workflow.swift` builds results and handles Keychain and clipboard operations.
- `Sources/Accounts.swift` generates TOTP codes and parses Google Authenticator exports. `Scanner.swift` handles camera scanning and import review.
- `Sources/Session.swift` manages authentication, the five-minute session, and cached codes.
- `build.py` generates Alfred configuration and packages Auth Scanner. Edit the generator directly. Files under `build/` and the root `.alfredworkflow` archive are generated.

## Build, Test, and Run

Use an Apple silicon Mac running macOS 14 or newer with Swift, Python 3, and Alfred Powerpack.

- `make test` compiles the Swift sources with `Tests/main.swift` and runs `build/tests`.
- `make build` signs the app, creates `Authenticator.alfredworkflow`, and runs `Tests/package.py` to verify signing, camera permissions, and Alfred argument handling.
- Double-click the archive to import it. Enter `auth` in Alfred and unlock, then reopen Alfred. Check filtering with `auth git`, the command menu with `auth c`, and locking with `auth c lock`.

## Coding Style and Naming

Use two-space indentation in Swift, UpperCamelCase for types, and lowerCamelCase for functions and variables. Format changed files with `xcrun swift-format format -i Sources/Workflow.swift`, substituting the relevant path. Use four spaces and snake_case for Python functions and variables.

## Testing and Security

Run both Make targets before submitting changes. Add regression cases to `Tests/main.swift` using `precondition` for expected results and `rejects` for invalid inputs. Group cases by behavior and use descriptive helper names. Use fixed timestamps for code rollover tests and synthetic accounts for imports.

Keep countdown refreshes limited to visible code results. Verify that ticks reuse cached codes without rereading Keychain. Never include real setup keys, export QR images, or live codes in fixtures, logs, or screenshots.

## Commits and Pull Requests

Use short imperative subjects such as `Preserve selection during countdown refresh`. Describe the behavior change, link related issues, and report automated and manual checks. Include redacted screenshots for visible changes when useful.
