# RZAK Vault

A text-document explorer from RIZ × ALK26. An administrator encrypts a document, previews its text, and grants or revokes read access for an existing account. Use Access register to inspect grants or Activity log to review document events.

![Preview of an encrypted local test fixture](docs/workflow.png)

## Provision an owner and reader

1. Use Node 24+. Copy `.env.example` to `.env` and set `VAULT_KEY` to a securely generated 32-byte hex key, generated for example with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.
2. Set a temporary 12+ character `APP_PASSWORD` and run `node --env-file-if-exists=.env server.mjs user workspace-admin admin`. Repeat with a different password and `reader member` in place of `workspace-admin admin`. Clear the variable.
3. Run `npm start`, sign in at http://127.0.0.1:3000, encrypt a training note, and grant read access to `reader`. Check the document in a separate browser session. Revoke the grant as the owner.

AES-256-GCM protects document content at rest. The server can decrypt it, and the title, account and grant metadata remain visible in SQLite. Back up the database and key separately. Documents are plain text up to 40,000 characters. Revocation cannot retract text already read. `npm test` checks authorization and storage behavior.
