# Setup Guide

Build, test, and development environment instructions for NLcURL.

---

## Prerequisites

| Requirement | Version | Purpose |
|---|---|---|
| Node.js | >= 18.17.0 | Runtime |
| npm | >= 9.0.0 | Package management (ships with Node.js) |

No native compiler, Python, or system libraries are required. NLcURL has zero runtime dependencies.

The test scripts need Node.js 22 or later, because they use glob patterns and `Promise.withResolvers()`.

Verify your environment:

```bash
node --version
# v18.17.0 or higher

npm --version
# 9.0.0 or higher
```

---

## Installation

Clone the repository and install development dependencies:

```bash
git clone <repository-url>
cd NLcURL
npm install
```

**Dev dependencies installed:**

| Package | Purpose |
|---|---|
| `typescript` | TypeScript compiler |
| `tsx` | TypeScript execution for tests and scripts |
| `prettier` | Code formatting |
| `@types/node` | Node.js type definitions |

The versions are in `package.json`.

---

## Building

Compile TypeScript source to JavaScript:

```bash
npm run build
```

This runs `tsc` and outputs compiled files to `dist/`:

```
dist/
  index.js          # Main entry point
  index.d.ts        # Type declarations
  index.js.map      # Source maps
  cli/
  core/
  http/
  tls/
  ...
```

**Clean build output:**

```bash
npm run clean
```

Removes the `dist/` directory entirely.

**Type checking without emitting:**

```bash
npm run lint
```

Runs `tsc --noEmit` to report type errors in `src/` without producing output files.

---

## Testing

NLcURL uses the Node.js built-in test runner with `tsx` for TypeScript support.

### Unit Tests

```bash
npm test
```

Runs: `node --import tsx --test test/unit/**/*.test.ts`

Unit tests cover single modules: TLS fingerprinting, cookie parsing, DNS codec, HTTP/1.1 and HTTP/2 clients, connection pool, cache logic, encoding, proxy connections, WebSocket, Server-Sent Events, CLI arguments, error handling, and more. They need no internet connection. Some of them start servers on the loopback address.

### Integration Tests

```bash
npm run test:integration
```

Runs: `node --import tsx --test test/integration/**/*.test.ts`

Integration tests exercise full request flows and the CLI against local test servers. `npm publish` runs the build and the unit tests, but not these tests, so run them before a release.

### All Tests

```bash
npm run test:all
```

Runs: `node --import tsx --test test/**/*.test.ts`

Executes the unit, integration and live test suites. The live tests send requests to public servers, so run `npm test` and `npm run test:integration` when you only want local tests.

### Live Tests

```bash
npm run test:live
```

Runs: `node --import tsx --test test/live/**/*.test.ts`

Live tests hit real public endpoints over the network (httpbin.org, google.com, cloudflare.com, amazon.com, etc.). They validate stealth TLS fingerprint impersonation, redirect handling, the response status of sites with bot detection, session behavior, and protocol negotiation against production servers. These tests are NOT meant for CI — run them manually.

Live tests include a `withTlsRetry` helper that retries on transient TLS and network errors and on the status codes 500 to 504, with exponential backoff (1s, 2s, 4s).

### Running a Specific Test File

```bash
node --import tsx --test test/unit/cookies-jar.test.ts
```

### Test Structure

```
test/
  helpers/
    self-signed.ts          # Creates a certificate for local TLS servers
  unit/                     # Unit tests (local servers only)
    cookies-jar.test.ts
    cookies-parser.test.ts
    dns-codec.test.ts
    buffer-reader.test.ts
    cache-store.test.ts
    ...
  integration/              # End-to-end tests (local servers)
    cli.test.ts
    connections.test.ts
    cross-module.test.ts
    http-version.test.ts
    request-body.test.ts
    session-http.test.ts
  live/                     # Live network tests (real servers)
    anti-bot.test.ts
    compression.test.ts
    fingerprint.test.ts
    http-client.test.ts
    redirect-errors.test.ts
    session.test.ts
    ...
    helpers.ts              # Retry helpers and assertions
```

---

## Formatting and Linting

### Format Code

```bash
npm run format
```

Runs Prettier across the project. `.prettierignore` excludes some files, among them all Markdown files.

### Check Formatting

```bash
npm run format:check
```

Runs Prettier in check mode — reports unformatted files without modifying them. Useful in CI.

### Type Checking

```bash
npm run lint
```

Runs the TypeScript compiler with `--noEmit` to detect type errors without generating output. This checks only `src/`. To check the tests too, use their own configuration:

```bash
npx tsc -p tsconfig.test.json
```

---

## Project Structure

```
NLcURL/
├── package.json            # Project metadata, scripts, dependencies
├── tsconfig.json           # TypeScript compiler configuration
├── tsconfig.test.json      # Type check of src/ and test/
├── CHANGELOG.md            # Changes of the current version
├── LICENSE                 # MIT license
├── README.md               # Project overview
├── docs/                   # This documentation
│   ├── api.md              # Complete API reference
│   ├── configuration.md    # All configuration options
│   ├── examples.md         # Usage examples
│   ├── modules.md          # Internal module architecture
│   ├── onboarding.md       # Getting started guide
│   └── setup.md            # This file
├── scripts/
│   └── update-psl.ts       # Public Suffix List updater
├── src/                    # Source code
│   ├── index.ts            # Main entry point (re-exports)
│   ├── core/               # Public API, session, request/response types, errors
│   ├── http/               # Protocol negotiation, connection pooling
│   │   ├── h1/             # HTTP/1.1 client, encoder, parser
│   │   └── h2/             # HTTP/2 client, frames, HPACK
│   ├── tls/                # Node.js TLS engine, session cache, ECH, pins, key log
│   │   └── stealth/        # Custom TLS 1.2/1.3 engine
│   ├── fingerprints/       # Browser profile database, JA3/JA4/Akamai
│   │   └── profiles/       # Individual browser profile data
│   ├── cookies/            # Cookie jar, parser, public suffix list
│   ├── cache/              # HTTP response cache
│   ├── hsts/               # HSTS policy store
│   ├── dns/                # DoH, HTTPS RR, DNS cache
│   ├── proxy/              # HTTP CONNECT, SOCKS4/5, proxy auth
│   ├── ws/                 # WebSocket client
│   ├── sse/                # Server-Sent Events client and parser
│   ├── middleware/         # Interceptors, retry, rate limiter
│   ├── utils/              # Compression, encoding, logging, buffers
│   └── cli/                # CLI entry point, argument parser, output
└── test/                   # Test suites
    ├── helpers/            # Shared test code
    ├── unit/               # Unit tests
    ├── integration/        # Integration tests
    └── live/               # Live network tests (real servers)
```

---

## TypeScript Configuration

The project uses strict TypeScript with the following compiler options:

| Option | Value | Purpose |
|---|---|---|
| `target` | ES2022 | Output ECMAScript version |
| `module` | Node16 | ESM with Node.js module resolution |
| `moduleResolution` | Node16 | Node.js ESM resolution algorithm |
| `lib` | ES2022 | Standard library types |
| `types` | node | Include the Node.js type definitions |
| `outDir` | ./dist | Compiled output directory |
| `rootDir` | ./src | Source root |
| `declaration` | true | Generate .d.ts type declaration files |
| `declarationMap` | true | Generate declaration source maps |
| `sourceMap` | true | Generate .js.map source maps |
| `strict` | true | All strict type-checking options |
| `noUncheckedIndexedAccess` | true | Add undefined to index signatures |
| `noImplicitOverride` | true | Require override keyword |
| `noPropertyAccessFromIndexSignature` | true | Require bracket notation for index signatures |
| `exactOptionalPropertyTypes` | false | Allow `undefined` as the value of an optional property |
| `forceConsistentCasingInFileNames` | true | Enforce consistent file name casing |
| `esModuleInterop` | true | CommonJS/ESM interop helpers |
| `skipLibCheck` | true | Skip type checks of declaration files |
| `resolveJsonModule` | true | Allow imports of JSON files |
| `isolatedModules` | true | Ensure each file can be independently transpiled |
| `newLine` | lf | Enforce Unix line endings |

`tsconfig.test.json` extends these options and adds the tests. It never writes output files.

The package is configured as ESM (`"type": "module"` in package.json).

---

## Publishing

The `prepublishOnly` script runs automatically before `npm publish`:

```bash
npm run prepublishOnly
# Equivalent to: npm run clean && npm run build && npm run test
```

This ensures the package is built from a clean state and the unit tests pass before publishing.

**Published files** (defined in `package.json` `files` field):

- `dist/` — compiled JavaScript, type declarations, and source maps
- `LICENSE` — MIT license
- `README.md` — project overview

npm always adds `package.json`. Source code, tests, docs, and dev configuration are excluded from the published package.

**Entry points:**

| Field | Value | Purpose |
|---|---|---|
| `main` | ./dist/index.js | Entry point for tools that do not read `exports` |
| `types` | ./dist/index.d.ts | TypeScript type declarations |
| `exports["."].import` | ./dist/index.js | ESM import entry point |
| `exports["."].types` | ./dist/index.d.ts | TypeScript types for ESM |
| `bin.nlcurl` | ./dist/cli/index.js | CLI executable |

`exports` has no entry for CommonJS, so `require("nlcurl")` fails with `ERR_PACKAGE_PATH_NOT_EXPORTED`.

---

## Maintenance Scripts

### Update Public Suffix List

```bash
npm run update-psl
```

Runs `tsx scripts/update-psl.ts` to fetch the latest Mozilla Public Suffix List and regenerate `src/cookies/psl-data.ts`. Run this periodically to keep cookie domain scoping accurate.
