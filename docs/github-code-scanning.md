# Run ghascan in GitHub Actions and upload SARIF

Save this as `.github/workflows/ghascan.yml`. Every action is pinned to a full commit SHA and the token is
read-only except for uploading results.

```yaml
name: ghascan
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload SARIF to the Security tab
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - name: Install ghascan
        run: pip install "git+https://github.com/GetProjectsIdea/GitHub-Actions-Security-Scanner-Python@main"
      - name: Scan workflows
        run: ghascan scan . -f sarif -o ghascan.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: ghascan.sarif
      - name: Fail on high or critical
        run: ghascan scan . -f github --fail-on high
```

For a stricter setup, commit a baseline once (`ghascan scan . --write-baseline .github/ghascan-baseline.json`)
and add `--baseline .github/ghascan-baseline.json` to the last step. Any new or edited workflow file is then
reported as GHA012 until someone reviews it and refreshes the baseline.

Pinning `pip install` to a commit SHA instead of `@main` is even safer for production pipelines.
