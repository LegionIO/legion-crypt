# frozen_string_literal: true

require 'openssl'
require 'base64'
require 'monitor'
require 'legion/logging/helper'
require 'legion/settings'

require 'legion/crypt/version'
require 'legion/crypt/settings'
require 'legion/crypt/cipher'
require 'legion/crypt/jwt'
require 'legion/crypt/vault/operation'
require 'legion/crypt/vault/cluster'
require 'legion/crypt/vault/reference_bindings'
require 'legion/crypt/vault'
require 'legion/crypt/lease_manager'
require 'legion/crypt/helper'
require 'legion/crypt/mtls'
require 'legion/crypt/cert_rotation'
require 'legion/crypt/spiffe'

module Legion
  module Crypt
    # Cluster configuration, client construction, and connected-state projection.
    # Vault session lifecycle lives on Legion::Crypt::Vault.
    extend Legion::Crypt::Vault::Cluster

    RMQ_ROLE_MAP = {
      agent:  'legionio-infra',
      worker: 'legionio-worker',
      infra:  'legionio-infra'
    }.freeze

    class << self
      attr_reader :stopping

      include Legion::Logging::Helper
      include Legion::Crypt::Cipher

      # --- Vault facade forwarding (public API surface) ---

      def read(path, type = nil, cluster_name: nil, **)
        Legion::Crypt::Vault.read(path, type, cluster_name: cluster_name)
      end

      def get(path, cluster_name: nil, **)
        Legion::Crypt::Vault.get(path, cluster_name: cluster_name)
      end

      def write(path, cluster_name: nil, **hash)
        Legion::Crypt::Vault.write(path, cluster_name: cluster_name, **hash)
      end

      def delete(path, cluster_name: nil, **)
        Legion::Crypt::Vault.delete(path, cluster_name: cluster_name)
      end

      def exist?(path, cluster_name: nil, **)
        Legion::Crypt::Vault.exist?(path, cluster_name: cluster_name)
      end

      def connect_vault
        Legion::Crypt::Vault.connect_vault
      end

      def vault_healthy?(**)
        Legion::Crypt::Vault.vault_healthy?
      end

      def vault_exists?(name)
        Legion::Crypt::Vault.vault_exists?(name)
      end

      def vault_client(cluster_name = nil)
        Legion::Crypt::Vault.vault_client(cluster_name)
      end

      def kerberos_principal(**)
        Legion::Crypt::Vault.active_session(cluster_name: nil)&.principal
      end

      def ldap_login(cluster_name:, username:, password:, **)
        Legion::Crypt::Vault.ldap_login(cluster_name: cluster_name, username: username, password: password)
      end

      def ldap_login_all(username:, password:, **)
        results = {}
        effective_cluster_configs.each do |name, config|
          next unless config[:auth_method]&.to_s == 'ldap'

          results[name] = ldap_login(cluster_name: name, username: username, password: password)
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.ldap_login_all', cluster_name: name)
          message = password.to_s.empty? ? e.message : e.message.gsub(password.to_s, '[REDACTED]')
          results[name] = { error: message }
        end
        results
      end

      def renew_sessions(**)
        Legion::Crypt::Vault.renew_sessions
      end

      def spiffe_svid
        @svid_rotation&.current_svid
      end

      def fetch_svid(**)
        @workload_client ||= Legion::Crypt::Spiffe::WorkloadApiClient.new
        @workload_client.fetch_x509_svid
      end

      def fetch_jwt_svid(audience:, **)
        @workload_client ||= Legion::Crypt::Spiffe::WorkloadApiClient.new
        @workload_client.fetch_jwt_svid(audience: audience)
      end

      # --- lifecycle ---

      def start(mode: nil, **)
        lifecycle_monitor.synchronize do
          if @started || @stopping
            log.info 'Legion::Crypt start ignored because the lifecycle is running or stopping'
            return
          end

          log.info 'Legion::Crypt startup initiated'
          log.debug 'Legion::Crypt start requested'
          if Legion::Settings[:crypt][:save_private_key]
            key = private_key
            ::File.open(Legion::Settings[:crypt][:private_key_path], ::File::WRONLY | ::File::CREAT, 0o600) do |file|
              file.chmod(0o600)
              file.truncate(0)
              file.write(key.to_pem)
            end
          end

          if Legion::Settings[:crypt][:vault][:enabled]
            Legion::Crypt::Vault.start(mode: mode)
          else
            log.info 'Legion::Crypt Vault is disabled; skipping Vault authentication and maintenance'
          end
          start_svid_rotation
          @started = true
          log.info 'Legion::Crypt startup completed'
        end
      end

      # Fetches the bootstrap RMQ credential under the active default session's token
      # and publishes it to the transport connection settings. The lease is owned by
      # that session (tracked for revocation); the identity swap retires it.
      def fetch_bootstrap_rmq_creds(**)
        return unless vault_connected? && Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] == true

        Legion::Settings.merge_settings('transport', Legion::Transport::Settings.default) if defined?(Legion::Transport::Settings)

        session = Legion::Crypt::Vault.active_session(cluster_name: nil)
        return if session.nil?

        bindings = Legion::Crypt::Vault::ReferenceBindings
        bindings.register_ref(:rabbitmq, :username, %i[transport connection user])
        bindings.register_ref(:rabbitmq, :password, %i[transport connection password])

        response = Legion::Crypt::Vault::Operation.with_timeout { session.logical_read(path: 'rabbitmq/creds/legionio-bootstrap') }
        return unless response&.data

        username = response.data[:username] || response.data['username']
        password = response.data[:password] || response.data['password']
        unless username && password
          log.warn 'Bootstrap RMQ credential fetch returned nil username or password — skipping settings update'
          return
        end

        lease_id = session.track_bootstrap_lease(name: :rabbitmq, path: 'rabbitmq/creds/legionio-bootstrap', response: response)
        bindings.publish(name: :rabbitmq, data: response.data)
        log.info "Bootstrap RMQ credentials acquired (lease: #{lease_id.to_s[0..7]}...)"
      rescue Legion::Crypt::Vault::Auth::AuthError, IOError, SystemCallError, Timeout::Error, Faraday::Error,
             Legion::Crypt::Vault::HTTPError => e
        handle_exception(e, level: :warn, operation: 'crypt.fetch_bootstrap_rmq_creds')
      end

      # Swaps the transport to identity-scoped RMQ credentials: reissues the rabbitmq
      # lease under the active session at the mode's role path and switches the
      # consumer, then retires the bootstrap lease. Raises when the switch is not
      # verified — the bootstrap lease is NOT revoked in that case.
      def swap_to_identity_creds(mode:, **)
        return unless vault_connected? && Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] == true
        return if mode == :lite

        session = Legion::Crypt::Vault.active_session(cluster_name: nil)
        raise 'Identity credential handoff requires an active Vault session' if session.nil?

        role = RMQ_ROLE_MAP.fetch(mode, "legionio-#{mode}")
        installed = session.reissue_lease(:rabbitmq, path: "rabbitmq/creds/#{role}")
        raise 'Identity credential handoff failed — bootstrap lease NOT revoked' unless installed

        Legion::Crypt::Vault::Operation.with_timeout { session.revoke_bootstrap_lease(name: :rabbitmq) }
      end

      def revoke_bootstrap_lease(**)
        session = Legion::Crypt::Vault.active_session(cluster_name: nil)
        return if session.nil?

        revoked = session.revoke_bootstrap_lease(name: :rabbitmq)
        log.info 'Bootstrap RMQ lease revoked' if revoked
      rescue Legion::Crypt::Vault::Auth::AuthError, IOError, SystemCallError, Timeout::Error, Faraday::Error,
             Legion::Crypt::Vault::HTTPError => e
        handle_exception(e, level: :warn, operation: 'crypt.revoke_bootstrap_lease')
      end

      def vault_connected?(**)
        return connected_clusters.any? if Legion::Settings[:crypt][:vault][:clusters].any?

        Legion::Settings[:crypt][:vault][:connected] == true
      end

      # Stops maintenance, then destroys every Vault session under one shared
      # deadline (leases, then tokens, then clients). Reports incomplete cleanup.
      def shutdown
        shutdown_started = lifecycle_monitor.synchronize do
          return if @stopping
          return unless @started || Legion::Crypt::Vault.live_session_count.positive?

          @stopping = true
          @started = false
          true
        end

        deadline = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) + Legion::Settings[:crypt][:vault][:shutdown_timeout]
        components = [
          [self, :stop_svid_rotation, { deadline: deadline }, false],
          [Legion::Crypt::Vault, :shutdown, { deadline: deadline }, true]
        ]
        run_shutdown_components(components)
      ensure
        if shutdown_started
          lifecycle_monitor.synchronize do
            @started = false
            @stopping = false
          end
        end
      end

      # --- JWT ---

      def issue_token(payload = {}, ttl: nil, algorithm: nil, **)
        jwt = Legion::Settings[:crypt][:jwt]
        algo = algorithm || jwt[:default_algorithm]
        token_ttl = ttl || jwt[:default_ttl]
        signing_key = algo == 'RS256' ? private_key : Legion::Settings[:crypt][:cluster_secret]

        Legion::Crypt::JWT.issue(payload, signing_key: signing_key, algorithm: algo, ttl: token_ttl, issuer: jwt[:issuer])
      end

      def verify_token(token, algorithm: nil, **)
        jwt = Legion::Settings[:crypt][:jwt]
        algo = algorithm || jwt[:default_algorithm]

        verification_key = algo == 'RS256' ? OpenSSL::PKey::RSA.new(public_key) : Legion::Settings[:crypt][:cluster_secret]

        Legion::Crypt::JWT.verify(token, verification_key: verification_key, algorithm: algo,
                                  verify_expiration: jwt[:verify_expiration], verify_issuer: jwt[:verify_issuer],
                                  issuer: jwt[:issuer])
      end

      def verify_external_token(token, jwks_url:, **)
        Legion::Crypt::JWT.verify_with_jwks(token, jwks_url: jwks_url, **)
      end

      private

      # Runs each shutdown component in order, collecting the cleanup operations that did not complete.
      def run_shutdown_components(components)
        incomplete = components.filter_map do |owner, operation, options, reports_cleanup|
          completed = owner.respond_to?(operation) ? owner.public_send(operation, **options) : owner.send(operation, **options)
          operation if reports_cleanup && !completed
        rescue StandardError => e
          handle_exception(e, level: :error, operation: "crypt.shutdown.#{operation}")
          operation
        end
        if incomplete.empty?
          log.info 'Legion::Crypt shutdown completed'
        else
          log.error "Legion::Crypt shutdown completed with incomplete Vault cleanup: #{incomplete.join(', ')}"
        end
      end

      def effective_cluster_configs
        clusters.empty? ? { nil => Legion::Settings[:crypt][:vault] } : clusters
      end

      def start_svid_rotation
        return unless Legion::Crypt::Spiffe.enabled?

        log.info 'Legion::Crypt starting SPIFFE SVID rotation'
        @svid_rotation = Legion::Crypt::Spiffe::SvidRotation.new
        @svid_rotation.start
      rescue IOError, SystemCallError, Timeout::Error, Legion::Crypt::Spiffe::Error => e
        handle_exception(e, level: :warn, operation: 'crypt.start_svid_rotation')
      end

      def stop_svid_rotation(deadline: nil)
        return unless @svid_rotation

        Legion::Crypt::Vault::Operation.with_timeout(deadline: deadline) { @svid_rotation.stop }
      ensure
        @svid_rotation = nil
      end

      # Reentrant so startup can activate Kerberos grants through the same login path as callers.
      def lifecycle_monitor
        @lifecycle_monitor ||= Monitor.new
      end
    end
  end
end
