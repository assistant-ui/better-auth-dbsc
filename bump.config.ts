import { defineConfig } from "bumpp";

// `main` takes changes only through pull requests, so the bump is committed on a release
// branch and the tag is pushed after the pull request merges.
export default defineConfig({
  commit: "chore: release v%s",
  tag: false,
  push: false,
});
