# Contributing

Thank you for helping. Bug reports, questions, documentation fixes and code are all welcome.

## Report a problem or ask for something

- **A bug:** [open an issue](https://github.com/akhilgupta18/do-not-believe-mechanism/issues/new/choose) with the version, what you did, what you expected and what happened. `./diagnostics.sh` (one server) creates a bundle without secrets that you can attach.
- **An idea:** open an issue that says who needs it and why. A small example of the situation helps more than a solution.
- **A vulnerability:** never in an issue. Follow [SECURITY.md](SECURITY.md).

## Run it

You need Node.js 22.18 or later (26 to build the programs for people's computers) and `make`. Nothing else: the API has an embedded PostgreSQL.

```bash
make dev       # API, console and a connector with demo data; Ctrl-C stops all
make test      # backend and console tests
make help      # everything else
```

## Change it

1. Read the [developer guide](docs/development/README.md): where things are, the rules for routes, SQL and audit events, and how to add a feature.
2. Write the test with the change. Every security-relevant change also needs an audit event and a line in the [threat model](docs/threat-model.md).
3. Update the docs. A test checks their links and that every setting is described.
4. Before you open a pull request, run `make verify`. It runs every suite, the browser tests and the Docker drills, and prints one table of results. No Docker? Run `make test` and say so in the pull request; the CI runs the rest.

Keep a pull request to one change, and explain in its description what it changes for the people who use DNB.

## Licence of contributions

DNB is under the [Apache License 2.0](LICENSE). By opening a pull request you agree that your contribution is licensed under it too (section 5 of the licence).

## Behaviour

Be kind and assume good intent. See the [code of conduct](CODE_OF_CONDUCT.md).

## Where things are decided

- [Architecture](docs/architecture.md): how the parts work and why
- [Threat model](docs/threat-model.md): the attacks considered, and what remains
