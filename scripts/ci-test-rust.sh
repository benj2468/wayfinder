#!/usr/bin/env bash
# CI's `test-rust`: the workspace's tests, plus three feature sets no workspace
# run builds, with coverage on `main` (`GITHUB_REF`). Coverage is a separate,
# slower instrumented build, so a PR runs plain nextest.
set -euo pipefail

if [[ "${GITHUB_REF:-}" == refs/heads/main ]]; then
  run=(cargo llvm-cov nextest --no-report)
else
  run=(cargo nextest run)
fi
"${run[@]}" --profile ci --workspace
"${run[@]}" --profile ci -p wayfinder-server --features embedded
"${run[@]}" --profile ci -p wayfinder-auth --features compact-sha512
"${run[@]}" --profile ci -p wayfinder-embedded-driver --features encryption
if [[ "${GITHUB_REF:-}" == refs/heads/main ]]; then
  cargo llvm-cov report --cobertura --output-path coverage.xml
  cargo llvm-cov report
fi
