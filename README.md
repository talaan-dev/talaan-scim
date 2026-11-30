# talaan-scim

SCIM 2.0 (RFC 7643/7644) adapter for Talaan.

Part of [Talaan](https://github.com/talaan-dev/talaan), a lightweight LDAPv3 + SCIM directory server with a full
change history. Axum routes for SCIM 2.0 (RFC 7643/7644) Users and Groups on the Talaan directory.

SCIM 2.0 Users and Groups under `/scim/v2`, including PATCH as Entra ID and Okta send it.

Docs: https://talaan-dev.github.io/docs/

```toml
[dependencies]
talaan-scim = "0.4.1"
```

License: Apache-2.0
