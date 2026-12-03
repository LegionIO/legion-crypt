# frozen_string_literal: true

require 'singleton'

module Legion
  module Crypt
    # Cross-gem compatibility entry point (legion-settings `lease://` resolution,
    # legion-data consumer reconnects). A stateless forwarder to the active default
    # session and the process-level reference bindings: it exists from load, answers
    # with or without Vault, and owns no lease or token state.
    class LeaseManager
      include Singleton
      include Legion::Logging::Helper

      def fetch(name, key, **)
        Legion::Crypt::Vault.active_lease_value(name, key)
      end

      def lease_data(name, **)
        Legion::Crypt::Vault.active_session(cluster_name: nil)&.lease_data(name)
      end

      def active_leases
        Legion::Crypt::Vault.active_session(cluster_name: nil)&.active_leases || {}
      end

      def fetched_count
        Legion::Crypt::Vault.active_session(cluster_name: nil)&.fetched_count || 0
      end

      # Existing Boolean contract. During an in-flight handoff the request is
      # queued/coalesced and false is returned; the queue drains against the session
      # active after commit or rollback.
      def reissue_lease(name, **)
        Legion::Crypt::Vault.reissue_requested(name)
      end

      # Explicit deferral entry: true when the request was accepted into the queue.
      def defer_reissue(name, **)
        Legion::Crypt::Vault.defer_reissue(name)
      end

      def update_settings_refs(settings:, publish: nil, **_opts, &)
        Legion::Crypt::Vault.update_settings_refs(settings: settings, publish: publish, &)
      end

      def push_to_settings(name, **)
        Legion::Crypt::Vault.active_session(cluster_name: nil)&.push_to_settings(name)
      end

      def vault_available?
        !Legion::Crypt::Vault.active_session(cluster_name: nil).nil?
      end
    end
  end
end
