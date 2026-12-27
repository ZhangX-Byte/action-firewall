# Contributing to Action Firewall

Bug reports, documentation corrections and small reproducible tests are
welcome. Use synthetic requests. Keep credentials, customer records, internal
URLs and private logs out of public issues and pull requests.

## Before submitting a change

Read [LICENSE](LICENSE), [COMMERCIAL.md](COMMERCIAL.md) and [NOTICE](NOTICE).
Starting with the v1.6.0 development line, the project distributes new work
under community and commercial terms. The following contribution terms
apply to new submissions only. They do not retroactively change earlier
contributions, including those released under Apache 2.0 through v1.5.0.

You keep the copyright in your original contribution. By including the
confirmation below, you grant the Action Firewall maintainer (ZhangX-Byte)
a perpetual, worldwide, non-exclusive, irrevocable, royalty-free license
to reproduce, modify, prepare derivative works of, display, perform,
distribute and sublicense your contribution in source and binary form,
including under the Community License and paid commercial terms.
This includes permission to authorize others to do the same through
multiple levels of distribution.

For patent claims you control that are necessarily infringed by your
contribution alone or together with the project as submitted, you also
grant the maintainer and recipients a worldwide, perpetual, non-exclusive,
royalty-free license to make, use, sell, offer for sale and import the
contribution as part of the project.

Only submit work you have authority to license. Obtain any employer or
client permission needed. Identify third-party material, its source and
its terms separately. Preserve the original notices and mark modified
files. The grant above covers only rights you can grant.

Include this statement in your pull request for a contribution to be merged.

> I have authority to submit this contribution and agree to the contribution
> terms in CONTRIBUTING.md at the base revision of this pull request.

Maintainers should verify that confirmation and the origin of third-party
material before merging. If the terms change or the pull request is rebased
onto different terms, obtain confirmation for the applicable revision.

## Checks

- For Go changes run `gofmt -l .`, `go vet ./...` and `go test -race ./...`.
  Use an isolated MySQL instance for [integration tests](README.md#local-checks--mysql-integration-tests).
- For console changes run `npm ci`, `npm run typecheck`, `npm test` and
  `npm run build` in `web/`. Leave the tracked embed placeholder intact.
- For the website build a fresh directory with `sh scripts/build-site.sh .local/site-check`
  after installing the web dependencies. Check English, Chinese, Japanese and Korean.
