# Contributing

Use Node.js 22 or newer. Install the locked development dependencies and run the local checks before opening a pull request.

```sh
npm ci --ignore-scripts
npm run check
```

The checks exercise the API, privacy rules, strict TypeScript consumers, CLI and packaged examples. For changes to storage, ORM observation or delivery, run the corresponding real-engine fixtures using disposable services. [Database setup](docs/DATABASES.md)

Keep changes to the public API consistent across CommonJS, ESM, declarations and examples. Use synthetic records in tests. Describe the affected operation, the observed result and the checks you ran.
