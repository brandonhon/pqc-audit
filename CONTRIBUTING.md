# Contributing

Issues and pull requests are welcome.

## Building and testing

You need Go (the version in `go.mod`). `make help` lists everything; the
usual loop is:

```sh
make test    # tests with the race detector
make lint    # gofmt, go vet and golangci-lint
make smoke   # runs the real local audit on your machine as a test
make run     # builds and opens the app
```

CI runs the same tests and the smoke test on Linux, macOS and Windows.

Other parts of the repository:

- `web/static` is the page, served from the binary. It is plain HTML, CSS
  and JavaScript with no build step.
- `site/` is the website. `make site-serve` previews it, and pushes to
  `main` publish it to GitHub Pages.
- `assets/icons/` holds the icons; `make icons` regenerates them and the
  Windows `.exe` icon (see its README).
- A `v*` tag builds every platform and publishes a GitHub release.

## Adding or changing a check

- Checks live in `internal/audit`. Report through the `Reporter`
  (`Fix`, `Review`, `Plan`, `Pass`, `Note`).
- Every finding title needs a one-line reason and an owner in
  `internal/audit/explain.go`; a test fails if one is missing.
- Fix text is actions only. Put commands on their own lines indented four
  spaces; the app and the reports show them as copyable code.
- Severities follow CNSA: below the CNSA 1.0 floor is "must fix",
  quantum-vulnerable but acceptable today is "plan for later".
- Add a test with a sample config or a fake server rather than relying
  on what your machine has installed.

## Commit messages

Use [scoped commits](https://scopedcommits.com/): `scope: description`,
for example `audit: check OpenVPN tls-groups`.
