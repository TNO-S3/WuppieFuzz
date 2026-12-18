# WuppieFuzz v1.8.1

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/WuppieFuzz-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/WuppieFuzz.svg">
  <img alt="Logo of WuppieFuzz." src="assets/WuppieFuzz.svg" width="40%" min-width="250px" align="right">
</picture>

TNO developed WuppieFuzz, a coverage-guided REST API fuzzer developed on top of
LibAFL, targeting a wide audience of end-users, with a strong focus on
ease-of-use, explainability of the discovered flaws and modularity. WuppieFuzz
supports all three settings of testing (black box, grey box and white box).

> [!NOTE]  
> For a quick, follow-along guidance please follow the [tutorial](./tutorial)!

## Media coverage

WuppieFuzz has been featured in:

- [The ONE Conference e-magazine 2024](https://emagazine.one-conference.nl/2024/finally-validate-your-publicly-exposed-interfaces-with-ease/)
- [Test your APIs easily with TNO's new REST API fuzzer](https://www.tno.nl/en/newsroom/insights/2024/10/application-security-testing/)
- [OpenAPI.tools listing: WuppieFuzz](https://openapi.tools/tools/wuppiefuzz)
- [Automated REST API Vulnerability Detection with WuppieFuzz (Nordic APIs on YouTube)](https://www.youtube.com/watch?v=JcV9RUBvb2w)
- [Thoughtworks Technology Radar: WuppieFuzz](https://www.thoughtworks.com/radar/tools/wuppiefuzz)


### Scientific publication

If you want to cite WuppieFuzz in academic work, please use the preferred
publication listed in [CITATION.cff](./CITATION.cff):

Rooijakkers, T., Nijsten, A., Daniele, C., Weitenberg, E., Groenewegen, R., &
Melissen, A. (2026). *WuppieFuzz: Coverage-Guided, Stateful REST API Fuzzing*.
In *Proceedings of the 12th International Conference on Information Systems
Security and Privacy (ICISSP), Volume 2*, 221-231. SciTePress.
https://doi.org/10.5220/0000217100004061

## License

WuppieFuzz is licensed under Apache-2.0; see [LICENSE](LICENSE).  
Third-party license notices are listed in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

## Quick install

For quick installation of WuppieFuzz for popular operating systems (MacOS,
Windows, Linux) see [releases](https://github.com/TNO-S3/WuppieFuzz/releases/) or use [`brew install wuppiefuzz`](https://formulae.brew.sh/formula/wuppiefuzz)

### Docker

You can build the docker image with `docker build . -t wuppiefuzz:local`. To use it, you must mount a folder containing your openapi spec. When fuzzing a service you are running locally (not in Docker), you need to specify host networking:

``` shell
docker run \
  --network host \
  -v ./fuzzing-folder:/fuzzing-folder \  # The folder will be populated with wuppiefuzz outputs
  -w /fuzzing-folder \
  wuppiefuzz:local fuzz --timeout 60 --report openapi.json
```



### Short how-to

[![How to use WuppieFuzz? - YouTube](./assets/demo_video.png)](https://www.youtube.com/watch?v=-oR4d9aXrqo)

## Prerequisites for development

To build the project you need to install the following dependencies and tooling:

```
sudo apt install -y build-essential pkg-config cmake  # General build tools
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh  # Rust
```

## Run

<picture>
  <img alt="WuppieFuzz in action." src="assets/WuppieFuzz-action.jfif" width="40%" min-width="250px" align="right">
</picture>

Before running WuppieFuzz, you have to start your (instrumented) target
application.

Additionally, you must supply WuppieFuzz with an **OpenAPI-specification** so it
knows how to generate and mutate its requests. For help on the command line
arguments, use the following:

```sh
$ cargo run -- --help # shows help for required parameters and flags

Usage: wuppiefuzz [OPTIONS] [OPENAPI_SPEC.YAML]
...
```

For example, to run WuppieFuzz against a Java target with the JaCoCo agent
attached, you specify its OpenAPI file (containing the URL the target is running
on in the API specification). In addition, you specify that the coverage format
is JaCoCo, and give the classes directory as follows:

```sh
cargo run -- fuzz openapi.yaml --coverage-format jacoco --jacoco-class-dir ../Targets/app/target/classes/
```

## Configuration file

If you want to use a configuration file instead of/in combination with command
line arguments, you can use the flag `--config <CONFIG_FILE>`. In case you use
command line arguments in combination with a configuration file, command line
arguments take precedence.

The configuration file should be a yaml file and contain a line for each command
line argument you want to specify, for example:

```yaml
coverage_format: jacoco
output_format: human-readable
source_dir: "/swagger-petstore/src/main/java"
jacoco_class_dir: "/swagger-petstore/target"
timeout: 20
```

An example run command could in this case be:

```sh
$ cargo run -- fuzz --config=config.yaml --report --coverage-host=localhost:6300 --timeout=10 ./openapi.yaml
```

This line would combine the arguments from the command line and from the config
file. Since the flag `--timeout` is specified in both, the timeout specified in
the command line (10 seconds) will take precedence.

In the directory `example_configs/` you will find two example config files to
use for generating coverage reports with JaCoCo for Java code and for generating
coverage reports with LCOV for Python code.

## Reports

At the end of a fuzzing campaign, WuppieFuzz writes a summary to stdout,
independently of `--log-level`. It includes the stop reason, finding
observations, and request and sequence counts for corpus minimization and
fuzzing. Request counts include responses received, not requests that failed
or timed out. Finding observations count repeated occurrences and request
timeouts; they are not a count of unique issues or saved reproducer files.
The reproducer directory may also contain files from earlier runs.

Use `--output-format=json` on `fuzz` for a single JSON summary on stdout
instead. The JSON report has `version`, `stop_reason`, `findings_observed`,
`reproducer_directory`, `corpus_minimization`, `fuzzing`, and `total` fields. Each phase has
`duration_seconds`, `sequences`, and `requests`. This changes the previous
behavior of `--output-format=json`, which selected JSON logging for `fuzz`.
While a campaign runs, periodic progress snapshots are logged at INFO and are
therefore suppressed at lower log levels.

The summary is produced after the fuzzing loop stops; failures during setup or
corpus minimization and forced termination may prevent it from being written.

### Diagnostic logging

Logs go to stderr and are controlled separately from the final report.
Use `--log-format=json` for newline-delimited JSON events or
`--log-format=human` for readable text. Each JSON event includes a timestamp,
level, target, and `fields`, including `fields.message` and any structured
event data. Dependency events and older messages may have fewer fields.
`--log-level` (or `LOG_LEVEL`) sets the global severity; target-specific
`RUST_LOG` directives can override it. The CLI `--log-format` also overrides
`log_format: human` or `log_format: json` in the YAML configuration.

Logs default to human-readable for all commands regardless of `--output-format`.
This changes previous non-fuzz behavior where JSON `output_format` also selected
JSON logs. Non-log diagnostics can also appear on stderr, so
stderr is not guaranteed to contain only JSON. Logs, especially at TRACE level,
can contain request data or credentials; treat them as sensitive.

`verify-auth`, `reproduce`, `dedup`, `output-corpus`, and `version` also accept
`--output-format=json`. Authentication verification and replay include
per-request outcomes in both formats, independently of the log level.
Credentials and exchange details are omitted by default; use
`--include-sensitive` on either command to include them. This changes previous
human-readable authentication output, which displayed credentials by default.
Endpoints may include literal path values, and some logs can contain secrets.
See [logging and report contracts](docs/observability.md) for details and links
to the JSON Schemas.

When you WuppieFuzz with the `--report` flag, a subdirectory is made inside
`reports/` with a timestamp as its name. All supported coverage report(s) are
written into this subdirectory. There are two types of coverage reports:

1. **endpoint coverage**: this can always be generated since it only requires
   the OpenAPI-spec.
2. **code coverage**: currently only supported for JaCoCo, but we aim to support
   more. The tricky part is that this requires a mapping from coverage to source
   files, and robust report generation that uses this.

On top of that a database is filled with all request information related to your
fuzzing campaign. This database can be visualised and explored through the
Grafana dashboard.

### Web Fuzzing Commons (WFC) report

The same `--report` flag also writes a `report.json` file into the
`reports/<timestamp>` directory, following the [Web Fuzzing Commons report
schema](https://github.com/WebFuzzing/Commons/blob/master/src/main/resources/wfc/schemas/report.yaml),
allowing results to be consumed by WFC-compatible tooling. It summarizes the
generated test cases, the endpoints and HTTP status codes covered, any faults
(validation errors) found, and basic coverage statistics (code coverage is
included only when a coverage agent - e.g. JaCoCo - is configured; in
black-box/endpoint-only mode only endpoint coverage is reported).

## Structure of this repository

- **assets**: logos, images, etc.
- **coverage_agents**: code and instructions for coverage tracking to slap onto
  various targets
- **example_configs**: example configuration files to configure WuppieFuzz
- **src**: source code of WuppieFuzz
- **tutorial**: an in-depth and low-level tutorial about how to fuzz a specific
  target and how to interpret fuzzing results
- **dashboard**: tooling to triage the fuzzing results and performance

For more information on each of these, see the READMEs in these directories.

## Development build

By default, WuppieFuzz vendors its C dependencies (OpenSSL, SQLite, Z3) so that
a regular `cargo build` works out of the box. For faster compilation during
development, you can disable all vendored dependencies and link against
system-installed libraries instead.

> [!NOTE]
> The `z3` crate requires Z3 4.15+, which is newer than the version shipped by
> most Linux distribution package managers. Install Z3 via
> [Homebrew](https://brew.sh/) (`brew install z3`) to get a compatible version.

### System dependencies

Install the following libraries on your system:

**Debian/Ubuntu:**

```sh
sudo apt install libssl-dev libsqlite3-dev
brew install z3  # apt's libz3-dev is too old; use Homebrew instead
```

On Linux, Homebrew installs to a non-standard path. Add its library directory
to your environment so the compiler and runtime linker can find Z3:

```sh
eval "$(brew shellenv)"
export LIBRARY_PATH="$(brew --prefix z3)/lib:$LIBRARY_PATH"
export LD_LIBRARY_PATH="$(brew --prefix z3)/lib:$LD_LIBRARY_PATH"
```

> [!TIP]
> Add the lines above to your `~/.bashrc` or `~/.zshrc` to make them permanent.

**Fedora (42+):**

```sh
sudo dnf install openssl-devel sqlite-devel z3-devel
```

**macOS (Homebrew):**

```sh
brew install openssl sqlite z3
```

### Cargo aliases

The repository includes cargo aliases in `.cargo/config.toml` that build with
`--no-default-features`, linking against all system libraries:

```sh
cargo dev-build          # build without vendored dependencies
cargo dev-run -- <args>  # run without vendored dependencies
cargo dev-test           # test without vendored dependencies
```

## Generating documentation

`cargo doc --no-deps` to generate documentation from comments in the source
code. The main page of the documentation will be
`target/doc/wuppiefuzz/index.html`
