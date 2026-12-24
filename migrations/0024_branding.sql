-- +goose Up
-- What an installation looks like (DESIGN.md section 11): its name, an accent
-- colour for each theme, and images kept as launcher icons are. The API
-- checks the colours' contrast.
ALTER TABLE settings
    ADD COLUMN installation_name text NOT NULL DEFAULT 'Katra' CHECK (length(installation_name) BETWEEN 1 AND 40),
    ADD COLUMN accent_color text NOT NULL DEFAULT '#3b4fd8' CHECK (accent_color ~ '^#[0-9a-f]{6}$'),
    ADD COLUMN accent_color_dark text NOT NULL DEFAULT '#7d8cff' CHECK (accent_color_dark ~ '^#[0-9a-f]{6}$'),
    ADD COLUMN logo_sha256 bytea, ADD COLUMN logo_content_type text,
    ADD COLUMN logo_dark_sha256 bytea, ADD COLUMN logo_dark_content_type text,
    ADD COLUMN background_sha256 bytea, ADD COLUMN background_content_type text,
    ADD CONSTRAINT settings_logo_fkey FOREIGN KEY (logo_sha256, logo_content_type) REFERENCES icons (sha256, content_type),
    ADD CONSTRAINT settings_logo_dark_fkey FOREIGN KEY (logo_dark_sha256, logo_dark_content_type) REFERENCES icons (sha256, content_type),
    ADD CONSTRAINT settings_background_fkey FOREIGN KEY (background_sha256, background_content_type) REFERENCES icons (sha256, content_type),
    ADD CONSTRAINT settings_images_check CHECK (
        (logo_sha256 IS NULL) = (logo_content_type IS NULL) AND (logo_dark_sha256 IS NULL) = (logo_dark_content_type IS NULL)
        AND (background_sha256 IS NULL) = (background_content_type IS NULL));
