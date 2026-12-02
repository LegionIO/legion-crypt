# frozen_string_literal: true

require 'legion/logging/helper'
require 'uri'
require 'legion/crypt/vault/client'
require 'legion/crypt/tls'
require 'legion/crypt/vault/operation'

module Legion
  module Crypt
    module Vault
      # Cluster configuration, client construction, and connected-state projection.
      # Sessions own their clients; this module no longer caches token-bearing clients
      # or publishes grants. Grant state publication lives on the Vault facade.
      module Cluster
        include Legion::Logging::Helper

        def cluster(name = nil)
          name = resolve_cluster_name(name)
          clusters[name]
        end

        def default_cluster_name
          name = Legion::Settings[:crypt][:vault][:default]
          name ? name.to_sym : clusters.keys.first
        end

        def clusters
          Legion::Settings[:crypt][:vault][:clusters]
        end

        # Clusters whose published grant state is live. The facade writes these config
        # keys on commit and disconnect; LegionIO and extensions read them directly.
        def connected_clusters
          now = Time.now
          clusters.select do |_, config|
            config[:token] && config[:connected] && !config[:relogin_required] &&
              (!config[:expires_at] || config[:expires_at] > now)
          end
        end

        def selected_connected_cluster_name(name = nil)
          active_clusters = connected_clusters
          return nil if active_clusters.empty?

          if name
            cluster_name = name.to_sym
            raise ArgumentError, "Vault cluster not connected: #{cluster_name}" unless active_clusters.key?(cluster_name)

            return cluster_name
          end

          default_name = Legion::Settings[:crypt][:vault][:default]&.to_sym
          return default_name if default_name && active_clusters.key?(default_name)

          active_clusters.keys.first
        end

        def resolve_cluster_name(name)
          return name.to_sym if name

          default_cluster_name
        end

        # One-shot reachability check on a bare Client-module host (no session, no
        # token — sys/health is unauthenticated). Standby codes are handled inside
        # health_initialized?; any other failure means unhealthy.
        def cluster_healthy?(cluster_name:)
          probe = Object.new.extend(Legion::Crypt::Vault::Client)
          probe.vault_client_configure(**resolve_connection(cluster_name: cluster_name))
          probe.health_initialized?
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_cluster.health', cluster_name: cluster_name || 'default')
          false
        ensure
          probe&.vault_client_shutdown
        end

        # Resolved connection parameters for one cluster: address, namespace,
        # timeout, and TLS material already resolved through Legion::Crypt::TLS
        # (circular dependency guarded). No token — sessions install their own.
        def resolve_connection(cluster_name:)
          config = cluster_name.nil? ? Legion::Settings[:crypt][:vault] : clusters.fetch(cluster_name)
          raise ArgumentError, "Vault cluster not configured: #{cluster_name.inspect}" unless config.is_a?(Hash)

          tls = Legion::Crypt::TLS.migrate_legacy(config[:tls] || {})
          # An explicit cluster verify (peer/none/mutual) always wins; only
          # unrecognized values fall back to the registered default.
          verify = %w[peer none mutual].include?(tls[:verify].to_s) ? tls[:verify].to_s : Legion::Settings[:crypt][:vault][:tls][:verify]
          namespace = config.key?(:namespace) ? config[:namespace] : Legion::Settings[:crypt][:vault][:vault_namespace]

          building = Thread.current[:legion_vault_tls_building] ||= []
          build_key = [cluster_name]
          raise IOError, 'Circular Vault TLS material dependency' if building.include?(build_key)

          building << build_key
          begin
            resolved = Legion::Crypt::TLS.resolve({ verify: verify, ca: tls[:ca], cert: tls[:cert], key: tls[:key] })
            %i[ca cert key].each do |attribute|
              raise IOError, "Configured Vault TLS #{attribute} could not be resolved" if tls[attribute] && resolved[attribute].nil?
            end
            params = { address: resolve_vault_address(vault_settings: config), namespace: namespace,
                       timeout: Legion::Settings[:crypt][:vault][:operation_timeout],
                       tls: { verify: resolved[:verify], ca: resolved[:ca], cert: resolved[:cert], key: resolved[:key] } }
            log.info "Vault connection resolved address=#{params[:address]} namespace=#{params[:namespace].inspect} tls_verify=#{resolved[:verify]}"
            params
          ensure
            building.delete(build_key)
          end
        end

        private

        def resolve_vault_address(vault_settings:, **)
          vault = Legion::Settings[:crypt][:vault]
          protocol = vault_settings[:protocol] || vault[:protocol]
          address  = vault_settings[:address] || vault[:address]
          port     = vault_settings[:port] || vault[:port]

          if address.match?(%r{\Ahttps?://})
            uri = URI.parse(address)
            protocol = uri.scheme
            address  = uri.host
            port     = uri.port if vault_settings[:port].nil?
          end

          "#{protocol}://#{address}:#{port}"
        end
      end
    end
  end
end
