# What the relay tells Service Connections about GitHub

CLOUD, 24 December 2026. All names and ids are invented.

- `repositories.jsonl`: replies of `GET /v1/relay/github/repositories`, recorded from the real route (tag
  `relay-repositories-v1`). `first-page` comes from an account with four installations: the second is suspended and the
  third is gone at GitHub, so neither has a row, and `cursor` leads to the fourth. There's no mark that something was left out.
- `events.jsonl`: event frames from the relay's connection. `origin: "recorded"` are the relay's own. The others carry
  GitHub's body exactly as GitHub sent it; here they're written after GitHub's documentation and shortened, so a real one has
  more members. Ignore what you don't know.

**Three things to know:**

1. `cortexkit_installation_bound` comes when somebody connects an installation, and again when the same person connects it
   with another set of repositories. `repositories: null` means that the list was too long: ask the route.
2. Whether GitHub sends `installation_repositories` for a new repository when "All repositories" is chosen, we haven't
   tested. So don't rely on the events alone; the hourly list is the truth.
3. **When an installation is disconnected at CortexKit** (by its owner, because he's no longer an administrator of the
   organization, because the App is gone at GitHub, or because another account connected it), the relay sends
   `cortexkit_installation_released`, since 26 December 2026. `reason` is `disconnected`, `admin_left`, `app_removed`,
   `moved` or null, and more may come. An event can get lost, so the list stays the truth here, too.
