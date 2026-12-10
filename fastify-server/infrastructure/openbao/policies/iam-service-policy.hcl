# Least-privilege policy for Enterprise Identity Platform backend services
path "secret/data/eip/tenants/*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "secret/metadata/eip/tenants/*" {
  capabilities = ["list", "read", "delete"]
}

path "secret/data/eip/signing/*" {
  capabilities = ["read"]
}

path "sys/health" {
  capabilities = ["read"]
}
