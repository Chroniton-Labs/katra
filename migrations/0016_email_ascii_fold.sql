-- +goose Up
-- One person per email address, ignoring the case of ASCII letters only
-- (DESIGN.md section 5). lower() folds by the database's collation, which
-- may map non-ASCII letters such as K (U+212A, Kelvin sign) to ASCII ones;
-- translate() maps exactly A-Z to a-z, as directory.SameEmail does. Two
-- people sharing an address under this fold stop this migration; they
-- already could not under lower().
DROP INDEX users_email_key;
CREATE UNIQUE INDEX users_email_key
    ON users (translate(email, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'))
    WHERE email IS NOT NULL;
