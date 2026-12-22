# Writing release notes

Before tagging a release, commit a file named `docs/releases/<tag>.md` with the changes it describes. Include the leading `v` in both the filename and the title. See [v0.3.0](v0.3.0.md) for an example.

The [release workflow](../../.github/workflows/release.yml) uses the first line as the GitHub Release title and the remaining Markdown as the body. A missing file, mismatched title, or empty body stops the job before the build.

- Start with `# Action Firewall <tag> — <short description>`.
- Explain the user-visible changes and any upgrade steps. Use absolute links to files at that tag so they work on GitHub Releases.
- End with a link comparing this tag with the previous release.

The [release archive](https://github.com/ZhangX-Byte/action-firewall/releases) also contains the original notes for v0.1.0 and v0.2.0.
