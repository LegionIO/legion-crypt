# frozen_string_literal: true

require 'legion/logging/helper'
require 'legion/settings'

module Legion
  module Crypt
    module Settings
      extend Legion::Logging::Helper

      def self.tls
        {
          enabled: false,
          verify:  'peer',
          ca:      nil,
          cert:    nil,
          key:     nil
        }
      end

      def self.mtls
        {
          enabled:                 false,
          vault_pki_path:          'pki/issue/legion-internal',
          cert_ttl:                '24h',
          renewal_window:          0.5,
          rotation_check_interval: 43_200,
          rotation_retry_initial:  1,
          rotation_retry_max:      60,
          fallback_common_name:    'legion.internal'
        }
      end

      def self.default
        {
          vault:                     vault,
          jwt:                       jwt,
          tls:                       tls,
          mtls:                      mtls,
          spiffe:                    spiffe,
          attestation:               { max_age_seconds: 300 },
          cs_encrypt_ready:          false,
          dynamic_keys:              true,
          cluster_secret:            nil,
          cluster_length:            32,
          cluster_secret_timeout:    5,
          cluster_secret_poll_start: 0.001,
          cluster_secret_poll_max:   0.5,
          save_private_key:          true,
          read_private_key:          true,
          private_key_path:          './legionio.key',
          rsa_key_bits:              2048,
          ed25519:                   { vault_key_prefix: 'keys' },
          partition_keys:            { derivation_context: 'legion-partition', vault_tenant_prefix: 'secret/data/legion/tenants' }
        }
      end

      # Fallback defaults for the Core-owned, optional `security.spiffe` section:
      # the section wins when present, these registered defaults apply when the
      # core section is absent. Transport budgets and the self-signed fallback
      # SVID policy live here (this gem owns them).
      def self.spiffe
        {
          socket_path:             '/tmp/spire-agent/public/api.sock',
          trust_domain:            'legion.internal',
          svid_renewal_ratio:      0.5,
          rotation_check_interval: 60,
          shutdown_join:           3,
          poll_slice:              1.0,
          connect_timeout:         5,
          read_timeout:            10,
          fallback_ttl:            3600,
          fallback_workload_id:    '/workload/legion',
          fallback_common_name:    'legion-fallback-svid'
        }
      end

      def self.jwt
        {
          enabled:                    true,
          default_algorithm:          'HS256',
          default_ttl:                3600,
          issuer:                     'legion',
          verify_expiration:          true,
          verify_issuer:              true,
          max_identity_groups:        50,
          jwks_tls_verify:            'peer',
          jwks_cache_ttl:             3600,
          jwks_miss_refresh_cooldown: 30,
          jwks_timeout:               10
        }
      end

      def self.vault
        {
          enabled:                   true,
          protocol:                  'http',
          address:                   'localhost',
          port:                      8200,
          token:                     ENV['VAULT_DEV_ROOT_TOKEN_ID'] || ENV['VAULT_TOKEN_ID'] || nil,
          connected:                 false,
          renewer_time:              5,
          renewer:                   true,
          operation_timeout:         5,
          shutdown_timeout:          10,
          renewal_ratio:             0.75,
          renewal_check_interval:    5,
          renewal_extension_epsilon: 5,
          mint_backoff_initial:      30,
          mint_backoff_max:          600,
          switch_retry_max:          30,
          handoff_budget:            300,
          rotation_budget_ratio:     0.25,
          lease_renewal_ratio:       0.5,
          lease_retry_max:           60,
          reconnect_polls:           20,
          reconnect_poll_interval:   0.1,
          push_cluster_secret:       false,
          read_cluster_secret:       false,
          kv_path:                   ENV['LEGION_VAULT_KV_PATH'] || 'legion',
          leases:                    {},
          default:                   nil,
          vault_namespace:           'legionio',
          kerberos:                  {
            service_principal: nil,
            auth_path:         'auth/kerberos/login'
          },
          jwt:                       {
            auth_path: 'auth/jwt/login',
            role:      'legion-worker'
          },
          ldap:                      {
            auth_path: 'auth/ldap/login'
          },
          tls:                       {
            verify: 'peer'
          },
          clusters:                  {},
          dynamic_rmq_creds:         false
        }
      end
    end
  end
end

Legion::Settings.register_library(:crypt, Legion::Crypt::Settings.default)
