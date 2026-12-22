-- An account is named by its account key (control.AccountKey: its email as
-- Go lowercases it), compared exactly. The email column's CITEXT case folding
-- decided it until now, which follows the database's locale and need not
-- agree with Go: under the C locale "Ädmin@example.test" and
-- "ädmin@example.test" were two accounts, and a sign-in as the second did not
-- find the first. The key is stored beside the email, which keeps the
-- spelling an account was stored with, and is unique; the email no longer is.
-- The "C" collation makes the key's index byte order, which no operating
-- system's locale update reorders.
--
-- The accounts this leaves without a key, every one there is, are keyed by
-- the API when it starts (EnsureSeedData), because only it computes the key.
-- Accounts that share a key are refused, named, before anything is written,
-- by this migration's check (oneAccountPerKey): which of them is the account
-- is an administrator's choice. An account whose email names no account (control.AccountKey refuses it) keeps
-- no key and cannot sign in, as before.
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_key TEXT COLLATE "C";
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_account_key ON users (account_key);
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_email_key;
