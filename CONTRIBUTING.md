# Contributing

Bug reports and focused pull requests are welcome. For anything larger than a small fix, open an issue first so we can agree on the scope.

## Development

Requires Node.js 24 or newer.

```sh
npm ci
npm run dev     # local development; the README says how to open or load the result
npm run check   # lint, typecheck, tests and build, as CI runs them
```

Work on a branch (`feat/…`, `fix/…`, `docs/…`), keep commits focused, and use [Conventional Commits](https://www.conventionalcommits.org/) messages such as `fix: handle empty input`. Add a test for any behaviour you change and note user-visible changes in `CHANGELOG.md`.

Keep it self-hosted and private: network access only to the services the project exists to work with, no telemetry, no third-party scripts, styles or fonts in the web app, and secrets only from the environment, never logged. Changes that need more, or that loosen the project's security settings (permissions, sign-in, Content-Security-Policy), will not be accepted.
