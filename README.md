# scafctl-plugin-secret

Retrieves and lists encrypted secrets from the scafctl secrets store
via HostService RPC calls without accessing the keychain directly.

## Installation

~~~bash
# Build from source using scafctl actions.yaml
scafctl run action build

# Or install from the scafctl catalog
scafctl plugins install secret
~~~

## Usage

Declare the `secret` plugin in `bundle.plugins` and reference
the **secret** provider in your resolvers (see [examples/solution.yaml](examples/solution.yaml)
for a complete runnable example):

~~~yaml
bundle:
  plugins:
    - name: secret
      kind: provider
      version: ">=0.1.0"

spec:
  resolvers:
    # Get a secret by exact name
    api-token:
      sensitive: true
      resolve:
        with:
          - provider: secret
            inputs:
              operation: get
              name: api-token
              required: true

    # Get a secret with a fallback value
    optional-token:
      sensitive: true
      resolve:
        with:
          - provider: secret
            inputs:
              operation: get
              name: optional-token
              required: false
              fallback: default-token

    # Get the first secret matching a regex pattern
    prod-secret:
      sensitive: true
      resolve:
        with:
          - provider: secret
            inputs:
              operation: get
              pattern: "^prod-.+$"
              required: true

    # List all available secret names
    all-secrets:
      resolve:
        with:
          - provider: secret
            inputs:
              operation: list
~~~

Validate and dry-run the bundled example solution:

~~~bash
scafctl validate -f examples/solution.yaml
scafctl run solution -f examples/solution.yaml --dry-run
~~~

### Operations

| Operation | Description |
|-----------|-------------|
| `get` | Retrieve a single secret by name or regex pattern |
| `list` | List all available secret names |

### Inputs

| Input | Required | Description |
|-------|----------|-------------|
| `operation` | Yes | One of: `get`, `list` |
| `name` | No | Exact secret name (for `get`; required if `pattern` not set) |
| `pattern` | No | Regex pattern to match secret names (for `get`; returns first match) |
| `required` | No | If true (default), error when secret not found; if false, return fallback |
| `fallback` | No | Value to return when secret not found and `required=false` |

## Development

Tasks are defined in [actions.yaml](actions.yaml) and executed with `scafctl`:

~~~bash
# Run tests
scafctl run action test

# Run tests with coverage
scafctl run action test-cover

# Check formatting (gofmt -s)
scafctl run action format-check

# Run linter
scafctl run action lint

# Run benchmarks
scafctl run action bench

# Build plugin binary
scafctl run action build

# Full local CI pipeline
scafctl run action ci
~~~

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache-2.0 -- see [LICENSE](LICENSE) for details.
