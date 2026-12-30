# v1.x (in progress)

## Highlights

## Features

- `verify-auth` now prints the request and response of the endpoint that failed authentication, and of every endpoint with the new `-v` flag (`-vv` for full response bodies) in [#432](https://github.com/TNO-S3/WuppieFuzz/pull/432)
- Before generating reports, log durations, execution and request counts, and average rates separately for corpus minimization and fuzzing, as well as a total for those measured phases, in [#433](https://github.com/TNO-S3/WuppieFuzz/pull/433)

## Fixes

- Treat an operation without `responses` (optional in OpenAPI 3.1) as declaring no statuses, instead of panicking at startup in [#430](https://github.com/TNO-S3/WuppieFuzz/pull/430)
- Generate examples for arrays defined by `prefixItems` or without `items` (both allowed in OpenAPI 3.1), instead of panicking during corpus generation. Example request bodies with an array schema are now arrays, not a single item. Response validation checks `prefixItems` entries by position instead of against `items`, in [#441](https://github.com/TNO-S3/WuppieFuzz/pull/441)

# v1.8.1 (2026-11-10)

## Highlights

Fuzzing campaigns can now export a `report.json` conforming to the [Web Fuzzing Commons](https://github.com/WebFuzzing/Commons) schema, opening the door to WFC-compatible tooling and cross-tool comparisons - just pass the existing `--report` flag. Every fault and covered endpoint/status in the report links to a real, replayable test case, and the HTML endpoint coverage report got a matching facelift: faults are grouped per endpoint/status right next to the spec-compliant example that was actually observed, instead of a separate flat list.

## Features

## Fixes

- Treat path parameters that are not templated in their path as query parameters, so they are still fuzzed instead of being dropped with an error during corpus generation in [#405](https://github.com/TNO-S3/WuppieFuzz/pull/405)
- Implement WFC-report support: `--report` now also writes a schema-compliant `report.json` alongside the existing HTML/coverage report, with every `testCaseId` guaranteed to resolve to a real, locatable test case, and code-coverage criteria omitted in black-box/endpoint-only mode in [#397](https://github.com/TNO-S3/WuppieFuzz/pull/397)
- Split the single generic injection-signature crash criterion into dedicated `PossibleLdapInjectionSignature`, `PossibleSqlInjectionSignature`, `PossibleNoSqlInjectionSignature`, `PossibleCommandInjectionSignature`, and `PossibleXssInjectionSignature` variants, each mapped to its own WFC security fault category; a 5xx response that is declared in the spec is likewise now a separate, configurable crash criterion (`Status5xxSpecified`, included by default) in [#397](https://github.com/TNO-S3/WuppieFuzz/pull/397)
- Repair regex patterns with an unescaped hyphen after a class escape (e.g. `[\w-/]`) so examples can still be generated, and log remaining regex failures once (then at debug level) in [#404](https://github.com/TNO-S3/WuppieFuzz/pull/404)
- Generate example request bodies for schemas with multiple `allOf` entries, schemas with properties but no `type`, and bodies made only of `allOf`/`oneOf`/`anyOf`; remaining empty-body warnings are logged once in [#406](https://github.com/TNO-S3/WuppieFuzz/pull/406)

# v1.8.0 (2026-10-07)

## Highlights

Adds .NET and OpenTelemetry-based coverage guidance, a crash deduplication command, and corpus seeding that now reuses values from earlier responses. Substantially hardens OpenAPI/Swagger spec parsing against non-standard real-world specs (with new v3.2 support), and fixes several WFC authentication bugs as well as stack overflows/panics on recursive or multi-type schemas.

## Features

- Adds support for .NET coverage based on cobertura and dotnet-coverage in [#336](https://github.com/TNO-S3/WuppieFuzz/pull/336)
- Adds support for coverage guidance using OpenTelemetry in [#358](https://github.com/TNO-S3/WuppieFuzz/pull/358)
- Adds crash deduplication command in [#334](https://github.com/TNO-S3/WuppieFuzz/pull/334)
- Fix corpus never referencing values from earlier responses in [#377](https://github.com/TNO-S3/WuppieFuzz/pull/377)

## Fixes

- Fix OpenAPI/Swagger spec parsing failures on several real-world benchmark APIs: missing/blank `info.title`/`info.version`, Swagger 2.0's non-standard `type: file` schemas, non-standard integer/number `format`s (e.g. `uint32`), duplicate JSON object keys, non-standard siblings of `$ref`, and missing response `description`s are now all handled by a new `roas`-based fallback parser (which also adds OpenAPI v3.2 support), and panics in both `openapiv3-extended`'s and `roas`'s own upgrade paths are now caught instead of crashing. The spec loader also now warns with specifics whenever it had to work around a non-standard or semantically invalid spec, instead of silently patching it in [#391](https://github.com/TNO-S3/WuppieFuzz/pull/391)
- Harmonizes requests-per-second vs sequences-per-second reporting. Previously the former could be lower than the latter, due to a mismatch in how both were measured. We now do our own bookkeeping for seq/sec reporting as well, ensuring the intuitive constraint that seq/sec > req/sec (a sequence contains at least one request) in [#372](https://github.com/TNO-S3/WuppieFuzz/pull/372)
- externalEndpointURL silently dropped (camelCase rename mismatch) in [#387](https://github.com/TNO-S3/WuppieFuzz/pull/387)
- Fix relative path in login of WFC not resolving to full URL in [#388](https://github.com/TNO-S3/WuppieFuzz/pull/388)
- Fix a stack overflow when fuzzing APIs with mutually recursive response schemas, by detecting `$ref` cycles in the link mutator; recursion-limit warnings are now also logged only once instead of flooding the terminal in [#389](https://github.com/TNO-S3/WuppieFuzz/pull/389)
- Fix a panic during corpus generation on schemas with multiple types, such as OpenAPI 3.1's nullable `type: [x, "null"]`; they are now handled like their non-null type in [#394](https://github.com/TNO-S3/WuppieFuzz/pull/394)

# v1.7.1 (2026-08-26)

## Highlights

## Features

## Fixes

- Persistent stack overflow fix for Windows build in [#365](https://github.com/TNO-S3/WuppieFuzz/pull/365)

# v1.7.0 (2026-08-26)

## Highlights

## Features

- Add `GrammarInterestingMutator`, generating varied injection payloads (SQLi, XSS, SSTI, command/LDAP/NoSQL injection, path traversal, XXE, format strings) from small regex grammars instead of a fixed wordlist, inspired by LibAFL's Nautilus grammar mutator in [#357](https://github.com/TNO-S3/WuppieFuzz/pull/357)
- Treat request timeouts as a fuzzing objective alongside crashes, so time-based blind injection findings (e.g. `SLEEP`/`WAITFOR DELAY` payloads) are now saved as solutions instead of only being logged in [#357](https://github.com/TNO-S3/WuppieFuzz/pull/357)
- Add content-based detection of injection side-effects: responses are now also checked for known database/LDAP/NoSQL error signatures and for verbatim reflection of suspicious payload values (e.g. unescaped `<script>`), surfaced as a new `PossibleInjectionSignature` crash criterion in [#357](https://github.com/TNO-S3/WuppieFuzz/pull/357)
- Update to LibAFL 0.16.1 (and bump `z3` to 0.20.2 to match its new requirement) in [#356](https://github.com/TNO-S3/WuppieFuzz/pull/356). As a result of the Z3 update, the `bundled-z3` feature was renamed to `vendored-z3`.
- Show a summary of the request sequence currently being fuzzed (`current_sequence`) in the monitor output, inspired by LibAFL's TUI monitor in [#356](https://github.com/TNO-S3/WuppieFuzz/pull/356)

## Fixes

- Occassional panic when duration is negative due to time corrections in [#346](https://github.com/TNO-S3/WuppieFuzz/pull/346)
- Harmonize stack size of builds to prevent crashes in Windows [#360](https://github.com/TNO-S3/WuppieFuzz/pull/360)

# v1.6.0 (2026-06-25)

## Highlights

Improved mutation quality and request typing, including a new splice mutator and typed parameter/body generation. Better campaign observability through richer dashboard insights and persisted run metadata in the reporting database. More reliable reproduction and corpus handling via crash-criteria support in `reproduce`, nested enum body support, and integer-preserving YAML deserialization.

## Features

- Introduce splice mutator in [#322](https://github.com/TNO-S3/WuppieFuzz/pull/322)
- Add more insights for use in dashboard in [#313](https://github.com/TNO-S3/WuppieFuzz/pull/313)
- Store run metadata in database in [#329](https://github.com/TNO-S3/WuppieFuzz/pull/329)

## Fixes

- Add support for crash-criteria in reproduce command in [#332](https://github.com/TNO-S3/WuppieFuzz/pull/332)
- Corpus format extended support for nested enums in body in [#328](https://github.com/TNO-S3/WuppieFuzz/pull/328)
- Fix AddRequestMutator to generate typed parameter/body contents instead of raw bytes in [#317](https://github.com/TNO-S3/WuppieFuzz/pull/317)
- Preserve integer values during YAML request deserialization in [#324](https://github.com/TNO-S3/WuppieFuzz/pull/324)

# v1.5.1 (2026-05-19)

## Highlights

Performance boost in SQL I/O resulting in a fuzzing perfomance boost of a factor 1.1x to 30x depending on fuzzing setup.

## Features

## Fixes

- Fix OAS3/OpenAPIv3 spec loading discrepancies [#310](https://github.com/TNO-S3/WuppieFuzz/pull/310)
- Fix coverage map updates and bit counting logic in [#309](https://github.com/TNO-S3/WuppieFuzz/pull/309)
- Fix endpoint coverage count for unexpected responses in [#308](https://github.com/TNO-S3/WuppieFuzz/pull/308)
- Optimize SQLite reporting performance: enable WAL journal mode, set SYNCHRONOUS=NORMAL, increase cache size, cache prepared statements, and batch inserts in transactions to minimise disk flushes in [#299](https://github.com/TNO-S3/WuppieFuzz/pull/299)

# v1.5.0 (2026-04-30)

## Highlights

- Added `publiccode.yml` metadata file, conforming to the publiccode standard for public software cataloging in [#296](https://github.com/TNO-S3/WuppieFuzz/pull/296)

## Features

- Implement support for WFC authentication format in [#282](https://github.com/TNO-S3/WuppieFuzz/pull/282)

## Fixes

- Use type-based fallback when schema-based example generation does not yield interesting parameters in [#285](https://github.com/TNO-S3/WuppieFuzz/pull/285)
- Fix typo in x-www-form-urlencoded content type in [#285](https://github.com/TNO-S3/WuppieFuzz/pull/285)
- Process requests for feedback so that parameter references can resolve in [#289](https://github.com/TNO-S3/WuppieFuzz/pull/289)
- Add documentation to the examples module and rename functions for consistency in [#291](https://github.com/TNO-S3/WuppieFuzz/pull/291)

# v1.4.3 (2026-03-16)

## Highlights

## Features

## Fixes

- Implement support for unvendored/unbundled installation in [#270](https://github.com/TNO-S3/WuppieFuzz/pull/270)

# v1.4.2 (2026-03-09)

## Highlights

## Features

## Fixes

- Implement recursion limit to deal with recursive/cyclic component definitions in [#243](https://github.com/TNO-S3/WuppieFuzz/pull/243)
- Reorder string examples so empty strings occur less often in [#252](https://github.com/TNO-S3/WuppieFuzz/pull/252)
- Take into account parameters specified at the path level in [#247](https://github.com/TNO-S3/WuppieFuzz/pull/247)
- Fix status code categorization in response validation in [#254](https://github.com/TNO-S3/WuppieFuzz/pull/254)
- Fix double URL-encoding bug for query parameters in [#256](https://github.com/TNO-S3/WuppieFuzz/pull/256) and [#261](https://github.com/TNO-S3/WuppieFuzz/pull/261)
- Use more common examples when generating corpus in [#257](https://github.com/TNO-S3/WuppieFuzz/pull/257)
- Extend interesting strings with more complicated SQLi in [#259](https://github.com/TNO-S3/WuppieFuzz/pull/259)

# v1.4.1 (2026-01-22)

## Highlights

Recursion bugfix for [#229](https://github.com/TNO-S3/WuppieFuzz/issues/229).

## Features

## Fixes

- Stop fuzzer when non-timeout transport error occurs in [#230](https://github.com/TNO-S3/WuppieFuzz/pull/230)
- Avoid infinite recursion (by circular (including self-)references in schemas) in [#235](https://github.com/TNO-S3/WuppieFuzz/pull/235)

# v1.4.0 (2026-01-15)

## Highlights

Major refactor enabling support for OpenAPI v3.1 and v3.2.

## Features

- Support for OpenAPI v3.1 and OpenAPI v3.2 implemented in [#217](https://github.com/TNO-S3/WuppieFuzz/pull/217)
- Improve corpus reference abstraction, making sure references to earlier requests' responses are expressed and understood correctly. Also improves the corpus file format, making it less verbose, in [#122](https://github.com/TNO-S3/WuppieFuzz/pull/122)
- Improve crash criteria granularity in [#162](https://github.com/TNO-S3/WuppieFuzz/pull/162)

## Fixes

- Fix vague error that would occur if timeout expires during corpus minimization, by not counting that phase against the timeout in [#199](https://github.com/TNO-S3/WuppieFuzz/pull/199)
- Remove duplicate coverage maps in [#205](https://github.com/TNO-S3/WuppieFuzz/pull/205)

# v1.3.0 (2025-09-24)

## Highlights

In this release, we improved parsing of OpenAPI specs, minimization of corpora before starting the fuzzing campaign (performance gains), and added support for specifying the target server through the command line arguments.

## Features

- Added unit tests for mutators in [#100](https://github.com/TNO-S3/WuppieFuzz/pull/100)
- Adds support for overriding the target server from the CLI in [#111](https://github.com/TNO-S3/WuppieFuzz/pull/111)
- Generate example parameters for the OpenAPI `allOf` keyword with just a single schema in [#118](https://github.com/TNO-S3/WuppieFuzz/pull/118)
- Support logging in the output-corpus subcommand in [#121](https://github.com/TNO-S3/WuppieFuzz/pull/121)
- Corpus minimization added in [#146](https://github.com/TNO-S3/WuppieFuzz/pull/146)
- Exit and notify user when instrumentation is not working in [#145](https://github.com/TNO-S3/WuppieFuzz/pull/145)

## Fixes

- Updated [LibAFL](https://github.com/AFLplusplus/LibAFL) to 0.15.3 in [#107](https://github.com/TNO-S3/WuppieFuzz/pull/107)
- Use a single file to store Jacoco exec data in [#114](https://github.com/TNO-S3/WuppieFuzz/pull/114).
- Fix a bug in corpus generation when no examples were found for a request body in [#137](https://github.com/TNO-S3/WuppieFuzz/pull/137)
- Parameter matching for corpus generation now detects resource-id and resourceId in addition to resource_id in [#143](https://github.com/TNO-S3/WuppieFuzz/pull/143)
- Consider AnyOf and AllOf schemas for parameter backreferences if they have exactly one element in [#144](https://github.com/TNO-S3/WuppieFuzz/pull/144)
- Improved corpus loading and fixed fallback when corpus loading fails in [#147](https://github.com/TNO-S3/WuppieFuzz/pull/147)
- Version hash compile-time instead of runtime in [#151](https://github.com/TNO-S3/WuppieFuzz/pull/151)
- Multiply overflow in corpus generation fixed in [#108](https://github.com/TNO-S3/WuppieFuzz/pull/108)
- Decrease logging verbosity in [#148](https://github.com/TNO-S3/WuppieFuzz/pull/148)

# v1.2.0 (2025-02-21)

## Highlights

## Features

- Adds support for setting power schedules for seed scheduling in [#73](https://github.com/TNO-S3/WuppieFuzz/pull/73)
- Adds custom executor enabling proper timeout kill and removing unsafe code in [#49](https://github.com/TNO-S3/WuppieFuzz/pull/49)
- Implement support for access and refresh tokens for OAuth in [#70](https://github.com/TNO-S3/WuppieFuzz/pull/70)

## Fixes

- Updated [LibAFL](https://github.com/AFLplusplus/LibAFL) to 0.15.0 in [#65](https://github.com/TNO-S3/WuppieFuzz/pull/65) thanks to [@tokatoka](https://github.com/tokatoka)
- Sqlite reporting: save body contents as text (instead of `&[u8]`) in [#76](https://github.com/TNO-S3/WuppieFuzz/pull/76/)

# v1.1.2 (2025-01-16)

## Highlights

## Features

## Fixes

- Removed `libssl` from installation prerequisites and added `build-essential` in [#45](https://github.com/TNO-S3/WuppieFuzz/pull/45)
- Temporary workaround for ctrl+c behaviour in [#47](https://github.com/TNO-S3/WuppieFuzz/pull/47)
- Update to LibAFL 0.14.1 in [#52](https://github.com/TNO-S3/WuppieFuzz/pull/52)

# v1.1.1 (2024-11-06)

## Highlights

## Features

## Fixes

- Split `LICENSE` into `LICENSE` and `LICENSE.THIRDPARTY` in [#18](https://github.com/TNO-S3/WuppieFuzz/pull/18)
- Use `unicode_truncate` crate instead of `String::truncate` to make sure we cut strings at a character boundary in [#29](https://github.com/TNO-S3/WuppieFuzz/pull/29)
- Added support for all remaining HTTP methods (options, connect) in [#32](https://github.com/TNO-S3/WuppieFuzz/pull/32)
- Support `text/plain` bodies when replacing backreference-type parameter values by actual values in [#40](https://github.com/TNO-S3/WuppieFuzz/pull/40)
- Fixes missing OpenSSL dependency by static compilation in [#43](https://github.com/TNO-S3/WuppieFuzz/pull/43)
- Added support for Regex anchors in [#35](https://github.com/TNO-S3/WuppieFuzz/pull/35)

# v1.1.0 (2024-09-17)

## Highlights

- Updated [LibAFL](https://github.com/AFLplusplus/LibAFL) from 0.11.2 to 0.13.2, special thanks to [@domenukk](https://github.com/domenukk) for initiating the update and thinking along.

## Features

## Fixes

- Bug in filtering of code coverage for JaCoCo (Java-based instrumentation) in [#9](https://github.com/TNO-S3/WuppieFuzz/pull/9)
- Endpoint coverage should be used as fallback guidance when fuzzing in black box setting in [#5](https://github.com/TNO-S3/WuppieFuzz/pull/5)
- Tweaks in logging in [#5](https://github.com/TNO-S3/WuppieFuzz/pull/5)
- Update to LibAFL 0.13.2 in [#5](https://github.com/TNO-S3/WuppieFuzz/pull/5)
- Add a multimap observer to let the scheduler use both endpoint coverage and line coverage when both are available in [#5](https://github.com/TNO-S3/WuppieFuzz/pull/5)
- Updated compatible dependencies releases [#4](https://github.com/TNO-S3/WuppieFuzz/pull/4)

# v1.0.0 (2024-09-12)

First release of WuppieFuzz.
