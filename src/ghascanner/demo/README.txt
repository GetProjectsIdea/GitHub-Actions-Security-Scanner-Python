Deliberately insecure GitHub Actions workflows used by `ghascan demo`.
They are training material for a defensive scanner. Every secret name is fake,
every network destination uses the reserved .invalid top-level domain, and the
files are stored outside .github/workflows so GitHub never runs them.
