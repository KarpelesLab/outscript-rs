#!/usr/bin/env bash
# Run from the repository root. Mark a self-contained Rust block by placing
# <!-- test-readme --> on the line immediately before its opening fence.
set -euo pipefail

# Use Cargo's normal integration test harness and dev-dependencies. Refuse
# to overwrite an existing file, and remove only the file created here.
mkdir -p tests
test_file=tests/readme_examples.rs
(set -o noclobber; : > "$test_file")
trap 'rm -f "$test_file"' EXIT

# Give each example its own scope and allow ? in snippets. Keep one output
# line per README line so compiler errors point to the original line numbers.
awk '
  /^<!-- test-readme -->$/ { marked = 1; print ""; next }
  marked {
    if ($0 != "```rust") {
      print "Expected a Rust fence at README.md:" NR > "/dev/stderr"
      exit 1
    }
    print "#[allow(unused_variables, unused_imports)] #[test] fn readme_line_" NR "() -> Result<(), Box<dyn std::error::Error>> {"
    marked = 0; inside = 1; next
  }
  inside && /^```$/ { print "Ok(()) }"; inside = 0; count++; next }
  { print inside ? $0 : "" }
  END {
    if (marked || inside || !count) {
      print "Missing or incomplete README tests" > "/dev/stderr"
      exit 1
    }
  }
' README.md > "$test_file"

cargo test --test readme_examples "$@"
