# @atlasauth/lit

## 0.2.1

- **type_widening:** `AtlasOrganizationMembership` now also types the fields the Frontend API returns: `id`, `permissions` and `public_metadata` on the membership, and `public_metadata` on its `organization`.

## 0.2.0 — 2026-11-13

- `@atlasauth/js` is now a peer dependency, so the app and every Atlas SDK share one copy.

## 0.1.1 — 2026-11-12

- Picks up `@atlasauth/design` 0.4.0 (zod 4, fixes a zod 3 memory-exhaustion advisory). No API change.

## 0.1.0

- First release: `<atlas-provider>`, `<atlas-signed-in>`, `<atlas-signed-out>`, `<atlas-loading>`, `<atlas-protect>`, `<atlas-sign-in>`, `<atlas-sign-up>` and `<atlas-sign-out-button>`, plus `createAtlasClient` and the context for building your own elements.
