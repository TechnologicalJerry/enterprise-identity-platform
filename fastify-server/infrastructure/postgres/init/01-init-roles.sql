-- Initialize separate migration owner role and least-privilege runtime role
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'eip_migrator') THEN
    CREATE ROLE eip_migrator WITH LOGIN PASSWORD 'eip_migrator_dev_password';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'eip_app') THEN
    CREATE ROLE eip_app WITH LOGIN PASSWORD 'eip_app_dev_password'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$$;

ALTER DATABASE enterprise_identity OWNER TO eip_migrator;
GRANT ALL PRIVILEGES ON DATABASE enterprise_identity TO eip_migrator;
GRANT ALL ON SCHEMA public TO eip_migrator;

GRANT CONNECT ON DATABASE enterprise_identity TO eip_app;
GRANT USAGE ON SCHEMA public TO eip_app;
