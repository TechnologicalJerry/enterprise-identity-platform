-- Migration 0000: Enable pgcrypto extension and ensure non-superuser runtime role compatibility
CREATE EXTENSION IF NOT EXISTS pgcrypto;
