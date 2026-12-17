# Security policy

weightgate decides whether an app loads a model, so a wrong "yes" is a security bug.

## Reporting a vulnerability

Please report it privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Please don't open a public issue for a security problem. If that button isn't there, open an issue that says only that you have a security report and want a private way to send it, with no details.

Include the model layout, the signature, the policy and what weightgate returned. A failing test is ideal. You'll get a reply within a few days, and a fix is released as soon as it's ready, with credit to you unless you'd rather not.

## What counts

- Any way to get `Ok` / `WG_OK` for a model that does not exactly match a signature from a trusted key or trusted Sigstore identity: content, file set or shard layout.
- Any way for a keyless signature from an identity or OIDC issuer the policy does not list to pass.
- Any way to make weightgate open, read or report on a file outside the model folder.
- A license claim in the report that did not come from the signed bytes.
- A receipt that verifies but misstates the decision, or a receipt for a model that wasn't checked.
- A panic, hang or unbounded allocation caused by a model file or a signature.

## What weightgate doesn't protect against

A valid signature proves origin and integrity, not that the model is safe. weightgate also can't stop an attacker who can modify the app itself, or who swaps files after the check and before the runtime opens them. See the [threat model](DESIGN.md#1-threat-model).
