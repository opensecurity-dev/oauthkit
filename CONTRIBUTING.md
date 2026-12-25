# Contributing to oauthkit

Thank you for helping. oauthkit is a security library, so changes are held to
the specifications it implements and are reviewed with that in mind.

## Before you start

- **Security issues:** do not open an issue. Follow [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the version, what you expected, what happened
  and, if you can, a failing test.
- **Larger changes:** open an issue first to agree on the approach, especially
  for changes to a public interface.

## Making a change

1. Fork the repository and create a branch.
2. Add or update tests. A change to a protocol flow should cite the section of
   the RFC or specification it follows.
3. Run the checks:

   ```sh
   go test ./...
   golangci-lint run ./...
   go run golang.org/x/vuln/cmd/govulncheck@latest ./...
   ```

4. If you change an interface that has a mock in `internal/`, regenerate the
   mocks with `make gen`.
5. If you change behavior a guide describes, update the page under `docs/`.
   To preview the site, install Zensical with
   `pip install -r requirements-docs.txt` and run `make docs-serve`.
6. Write commit messages in the
   [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)
   format, for example `fix(pkce): reject an empty code_verifier`.
7. Open a pull request.

## Code of Conduct

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0.
