<!--
Fixing a vulnerability that is not public yet? Do not open a pull request.
Report it privately: https://github.com/notglossy/secure-oidc-login/security/advisories/new
-->

## Summary

<!-- What changes, and why? -->

Closes #

## Impact on existing sites

<!--
Say whether administrators must do anything when they upgrade, and whether this
changes sign-in, token or session handling, user matching, or defaults.
If nothing changes for them, write "No administrator action is required."
-->

## Testing

<!--
What did you run, and what did you try by hand (WordPress version, identity provider)?
Say what you did not test. CI runs these:
  composer phpcs
  composer phpstan
  composer test
-->

## Checklist

- [ ] Tests cover the change, including failure paths
- [ ] `CHANGELOG.md` is updated under **Unreleased**, with upgrade notes if needed
- [ ] `README.md` is updated if settings, environment variables, hooks or log reason codes changed
- [ ] No secrets, tokens or personal data in code, logs, tests or screenshots
