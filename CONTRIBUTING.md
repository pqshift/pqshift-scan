# Contributing

Bug reports, missed detections and false positives are the most useful contributions. A minimal file that reproduces the problem is enough.

## Adding a test case

Corpus cases live in `scanner/test/fixtures/<lang>/cases/`, one file per case. Mark the line a finding must cover with a comment `pqshift:expect <ruleId>`, or `pqshift:expect-next <ruleId>` on the line before. A file without a marker is a negative case: the scanner must report nothing for it.

`scanner/test/corpus.test.ts` scans every case and fails if precision drops below 90% or recall below 85% for any language. Do not name fixture directories `build/`, `dist/`, `out/` or `target/`, since the scanner skips them.

## Pull requests

- Run `npm run typecheck && npm test` before opening one.
- Keep changes focused. New rules need fixtures for both a true positive and a near miss.
- Version thresholds (Go, Node, JDK, OpenSSL, OpenSSH) need a source link in a code comment.

By contributing you agree that your contribution is licensed under Apache-2.0.
