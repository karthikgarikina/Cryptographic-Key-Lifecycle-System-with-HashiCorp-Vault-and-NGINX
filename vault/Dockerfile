FROM hashicorp/vault:1.9.0
COPY vault.hcl /vault/config/vault.hcl
COPY docker-entrypoint.sh /usr/local/bin/persistent-vault
RUN chmod +x /usr/local/bin/persistent-vault
ENTRYPOINT ["/usr/local/bin/persistent-vault"]
