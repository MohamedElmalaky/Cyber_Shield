# Sanitized configuration examples

These files are examples, not live service configuration and not proof of a working stack.

- elasticsearch.example.yml changes the original wildcard HTTP bind to loopback.
- kibana.example.yml replaces the original service token and encryption keys with environment placeholders and localizes private endpoints. It also uses placeholders for certificate paths and the CA fingerprint.
- winlogbeat.example.yml replaces private endpoint addresses and uses an environment placeholder for the Elastic password.
- winlogbeat.reference.yml remains separate under the infrastructure component as reference material.

Before use, set secrets through an approved secret store, verify TLS/certificate configuration, confirm product-version compatibility, and choose only authorized network binds. Original config files remain unchanged in the source folder and were not staged.
