# Contributing

## Run it

You need Node.js 22.18 or later and `make`. Nothing else: the API has an embedded PostgreSQL.

```bash
make dev       # API, console and a connector with demo data; Ctrl-C stops all
make test      # backend and console tests
make help      # everything else
```

## Change it

1. Read the [developer guide](docs/development/README.md): where things are, the rules for routes, SQL and audit events, and how to add a feature.
2. Write the test with the change. Every security-relevant change also needs an audit event and a line in the [threat model](docs/threat-model.md).
3. Update the docs. A test checks their links and that every setting is described.
4. Before you open a pull request, run `make verify`. It runs every suite, the browser tests and the Docker drills, and prints one table of results.

## Where things are decided

- [Architecture](docs/architecture.md): how the parts work and why
- [Task tracker](docs/development/TASKS.md): what is done and what comes next
- [Releasing](docs/development/releasing.md): how a version is published

Found a vulnerability? See [SECURITY.md](SECURITY.md).
