# frozen_string_literal: true

require 'legion/logging/helper'
require 'legion/crypt/vault/operation'
require 'legion/crypt/vault/reference_bindings'

module Legion
  module Crypt
    module Vault
      # Lease operations mixed into Vault::Session. Every method acts on the including
      # session's own client, token, and instance state: no client parameters, no shared
      # manager, no separate thread. The session's @state_mutex, @generation, and
      # per-lease locks guard all of it. A lease issued under this session's token is
      # renewed, replaced, and revoked only by this session.
      #
      # Consumer switches are settings-mediated: publish this session's credential pair,
      # invoke the consumer's existing rebuild, verify with the consumer's own predicate.
      # trigger_reconnect reports true (verified), false (demonstrably failed), or
      # :uncertain (state cannot be established — e.g. PostgreSQL's test connection
      # timed out after the pool credentials were already replaced). Uncertain states
      # retain both lease sets; they are never resolved by revoking a credential a
      # consumer may hold.
      module Leases
        include Legion::Logging::Helper

        # Operational policy (check interval, retry ceiling, renewal ratio,
        # reconnect polls) is registered under crypt.vault — see
        # Legion::Crypt::Settings.vault.

        attr_reader :active_leases

        # --- reads (expiry-gated: expired credentials are never exposed) ---

        def lease_data(name)
          @state_mutex.synchronize { cached_lease_data(name: name.to_sym) }
        end

        def fetch(name, key)
          data = lease_data(name)
          return unless data

          data.key?(key.to_sym) ? data[key.to_sym] : data[key.to_s]
        end

        def fetched_count
          @state_mutex.synchronize { @active_leases.count { |name, _lease| cached_lease_data(name: name) } }
        end

        # --- acquisition ---

        # Acquires every configured lease under this session's token. Acquisition is
        # ALWAYS record-only: it fetches and caches the credential, it does not
        # rebuild any consumer. Boot consumers read their credentials from settings
        # at their own setup time (the resolver resolves lease:// against this
        # session's cache); there is no running consumer to rebuild at boot. Consumer
        # switches happen only where a consumer demonstrably exists — the login
        # switch pass, the candidate cutover loop, and runtime reissues. Failures
        # stay pending with bounded backoff.
        def acquire_initial_leases(definitions:, **)
          (definitions || {}).each do |name, opts|
            break unless lifecycle_current?

            name = name.to_sym
            path = opts['path'] || opts[:path]
            next unless path

            valid = @state_mutex.synchronize { lease_valid?(name: name, path: path) }
            next if valid

            pending = @state_mutex.synchronize { @pending[name] }
            next if pending && pending[:path] == path && pending[:next_attempt_at] > monotonic_now

            acquire_lease(name: name, path: path)
          end
        end

        # Public compatibility entry (LeaseManager facade, the data auth-failure hook):
        # replaces one lease with a fresh credential under this session's token and
        # switches the running consumer to it (publish + rebuild + verify). Returns
        # true only when the switch is verified; a failed switch schedules a bounded
        # retry and the previous credential is restored when the consumer is healthy.
        def reissue_lease(name, path: nil, pending: nil, **)
          name = name.to_sym
          lease = @state_mutex.synchronize { @active_leases[name]&.dup }
          return false unless lifecycle_current?
          return false unless lease_operation_current?(name: name, pending: pending, lease: lease)

          path ||= lease&.dig(:path) || lease_definition_path(name)
          return false unless path

          @state_mutex.synchronize { @effective_defs[name] ||= { path: path } }
          response = read_dynamic_lease(path: path)
          unless response && response.data.is_a?(Hash)
            schedule_retry(name: name, path: path, operation: :reissue)
            return false
          end

          switch_lease(name: name, path: path, response: response,
                       restore_data: restore_source_for(name)) == :switched
        end

        # Publishes this session's current data for one lease to its registered
        # destinations. Returns the number of successful writes (0 when the lease has
        # no data or destinations).
        def push_to_settings(name, **)
          name = name.to_sym
          return 0 unless lifecycle_current?
          return 0 unless consumer_publish_entitled?

          data = lease_data(name)
          return 0 if data.nil? || Legion::Crypt::Vault::ReferenceBindings.destinations_for(name).empty?

          written = Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: data)
          log.info "Lease '#{name}' pushed to settings — #{written} reference(s) updated" if written.positive?
          written
        end

        # Tracks a one-off dynamic lease (the bootstrap RMQ credential): owned by this
        # session for revocation, cached for restore, but not an active lease entry.
        def track_bootstrap_lease(name:, path:, response:, **)
          name = name.to_sym
          raise ArgumentError, "Bootstrap lease for #{name} requires lease data" unless response&.data.is_a?(Hash)

          ownership = track_ownership(lease_id: response.lease_id)
          @state_mutex.synchronize do
            @bootstrap_leases ||= {}
            previous = @bootstrap_leases[name]&.dig(:ownership)
            @owned_leases[previous][:retired] = true if previous && @owned_leases[previous]
            @bootstrap_leases[name] = { path: path, data: response.data, ownership: ownership }
          end
          response.lease_id
        end

        def bootstrap_lease_data(name)
          @state_mutex.synchronize { @bootstrap_leases&.dig(name.to_sym, :data) }
        end

        # Revokes this session's tracked bootstrap lease. Returns false when there is
        # nothing tracked; revocation failures are reported, never raised.
        def revoke_bootstrap_lease(name:, **)
          name = name.to_sym
          ownership = @state_mutex.synchronize do
            entry = @bootstrap_leases&.[](name)
            @bootstrap_leases&.delete(name)
            key = entry&.dig(:ownership)
            # retire first: revoke_owned_lease only acts on retired ownership.
            @owned_leases[key][:retired] = true if key && @owned_leases[key]
            key
          end
          return false unless ownership

          revoke_owned_lease(key: ownership)
        end

        # --- the consumer switch ---

        # Drives one lease to a terminal or retryable handoff state. Reuses this
        # session's unexpired lease when available; otherwise fetches a fresh one.
        # Returns :switched, :restored, :uncertain, or nil (nothing to do this pass).
        def advance_lease_switch(name:, pending: nil)
          name = name.to_sym
          lease = @state_mutex.synchronize { @active_leases[name]&.dup }
          return nil unless lifecycle_current?
          return nil unless lease_operation_current?(name: name, pending: pending, lease: lease)

          data = lease_data(name)
          if lease.nil? || data.nil?
            path = lease&.dig(:path) || lease_definition_path(name)
            return nil unless path

            response = read_dynamic_lease(path: path)
            unless response && response.data.is_a?(Hash)
              schedule_retry(name: name, path: path, operation: :switch)
              return nil
            end

            switch_lease(name: name, path: path, response: response,
                         restore_data: restore_source_for(name))
          else
            reverify_switch(name: name)
          end
        end

        # Re-attempts a switch using this session's existing (unexpired) lease —
        # re-verifies the published credential, never re-fetches. A down consumer is
        # retried with the SAME credential; only a healthy consumer rejecting it
        # (:restored) abandons the attempt until the next rotation.
        def reverify_switch(name:)
          name = name.to_sym
          unless consumer_publish_entitled?
            # Superseded active: this retry is meaningless — the consumer belongs
            # to the candidate. Drop the pending entry instead of republishing.
            @state_mutex.synchronize { @pending.delete(name) }
            return nil
          end
          data = lease_data(name)
          return nil unless data

          Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: data)
          outcome = trigger_reconnect(name)
          if outcome == true
            record_consumer_on(name, data)
            @state_mutex.synchronize { @pending.delete(name) }
            restore_after_lost_entitlement(name: name) unless consumer_publish_entitled?
            :switched
          elsif restore_after_failed_switch(name: name, restore_data: restore_source_for(name))
            # Consumer is healthy on the previous credential: this credential was
            # rejected, not the consumer down. Retiring our lease; the record is
            # gone — the next rotation or an on-demand reissue starts fresh.
            retire_current_lease(name: name)
            @state_mutex.synchronize do
              @active_leases.delete(name)
              @lease_cache.delete(name)
              @pending.delete(name)
            end
            :restored
          else
            schedule_retry(name: name, path: @state_mutex.synchronize { @active_leases[name]&.dig(:path) }, operation: :switch)
            :uncertain
          end
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_leases.reverify_switch', lease_name: name)
          :uncertain
        end

        # Publishes this session's credential pair for one lease, rebuilds the consumer,
        # and verifies. On failure restores the previous pair and re-verifies.
        #   :switched  — settings and consumer verified on this session's credentials
        #   :restored  — consumer verified back on the previous credentials; this
        #                session's lease for the name is retired (revoked)
        #   :uncertain — consumer state cannot be established; both lease sets retained
        #   :recorded  — this session may not drive the consumer (superseded active
        #                during a handoff): the record was updated without publishing
        def switch_lease(name:, path:, response:, restore_data:, **)
          name = name.to_sym
          data = response.data
          raise ArgumentError, "Vault returned invalid lease data for #{name}" unless data.is_a?(Hash)

          validate_lease_data!(name: name, data: data)

          now = Time.now
          ttl = response.lease_duration || 0
          ownership = track_ownership(lease_id: response.lease_id)
          candidate = { lease_id: response.lease_id&.to_s, lease_duration: ttl, renewable: response.renewable?,
                        expires_at: ttl.positive? ? now + ttl : nil, fetched_at: now, path: path, ownership: ownership }

          previous = @state_mutex.synchronize { @active_leases[name] }
          unless consumer_publish_entitled?
            # Record-only: the consumer may still be on the previous credential
            # until the candidate switches, so the previous ownership stays LIVE
            # (retired and revoked only at this session's teardown). No publish,
            # no reconnect, no retirement.
            @state_mutex.synchronize do
              @active_leases[name] = candidate
              @lease_cache[name] = data
              @pending.delete(name)
              @wake.broadcast
            end
            return :recorded
          end
          Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: data)
          outcome = trigger_reconnect(name)
          if outcome == true
            commit_switch(name: name, candidate: candidate, data: data, previous: previous)
            record_consumer_on(name, data)
            restore_after_lost_entitlement(name: name) unless consumer_publish_entitled?
            :switched
          elsif restore_after_failed_switch(name: name, restore_data: restore_data)
            # Consumer is healthy on the previous credential: this credential was
            # rejected, not the consumer down. Abandon until the next rotation.
            retire_ownership(ownership)
            @state_mutex.synchronize do
              if previous
                @active_leases[name] = previous
                @lease_cache[name] = restore_data
              else
                @active_leases.delete(name)
                @lease_cache.delete(name)
              end
              @pending.delete(name)
              @wake.broadcast
            end
            record_consumer_on(name, restore_data)
            :restored
          else
            # Consumer state cannot be established (down or unknown): keep our
            # credential published and re-verify on backoff — never re-fetch.
            commit_switch(name: name, candidate: candidate, data: data, previous: previous)
            schedule_retry(name: name, path: path, operation: :switch)
            :uncertain
          end
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_leases.switch_lease', lease_name: name)
          schedule_retry(name: name, path: path, operation: :switch)
          :uncertain
        end

        # Post-publication fence: the entitlement check and the publish are NOT
        # atomic — a handoff can start (or commit) in between. If this session
        # lost entitlement after publishing, and the entitled successor (the
        # candidate while the handoff is in flight, the active session after
        # commit) already VERIFIED this lease, restore the successor's data and
        # reconnect: the consumer converges on the winner's credential instead of
        # one this session is about to have revoked.
        def restore_after_lost_entitlement(name:, **)
          name = name.to_sym
          successor = Legion::Crypt::Vault.candidate_session(cluster_name: @cluster_name)
          successor ||= Legion::Crypt::Vault.active_session(cluster_name: @cluster_name)
          return unless successor
          return if successor.equal?(self)
          return unless successor.lease_state(name) == :switched

          data = successor.lease_data(name)
          return if data.nil? || data.empty?

          Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: data)
          trigger_reconnect(name)
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.restore_lost_entitlement', lease_name: name)
        end

        # Restores the previous credential pair and re-verifies the consumer.
        def restore_after_failed_switch(name:, restore_data:)
          return false if restore_data.nil? || restore_data.empty?

          Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: restore_data)
          trigger_reconnect(name) == true
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_leases.restore_switch', lease_name: name)
          false
        end

        # Installs a candidate lease record for this session (replacing any previous
        # record for the name, which is retired) and retires due owned leases.
        def commit_switch(name:, candidate:, data:, previous:)
          @state_mutex.synchronize do
            previous_ownership = previous&.dig(:ownership)
            @owned_leases[previous_ownership][:retired] = true if previous_ownership && @owned_leases[previous_ownership]
            @active_leases[name] = candidate
            @lease_cache[name] = data
            @pending.delete(name)
            @wake.broadcast
          end
          retire_owned_leases
        end

        # --- consumer rebuild with the verified acceptance contracts ---

        # Rebuilds the consumer for one lease from shared settings (which the caller has
        # just published) and verifies. Returns true, false, or :uncertain — see the
        # module comment.
        def trigger_reconnect(name, **)
          return :uncertain unless lifecycle_current?

          case name.to_sym
          when :rabbitmq
            return true unless defined?(Legion::Transport::Connection)

            connection = Legion::Transport::Connection
            connection.force_reconnect
            # Bunny starts sessions asynchronously: a returned force_reconnect does
            # not yet mean an open session. Bounded wait for the handshake instead
            # of one racy check (a successful reconnect must not read as a failure).
            vault = Legion::Settings[:crypt][:vault]
            vault[:reconnect_polls].times do
              return true if connection.session_open?

              sleep vault[:reconnect_poll_interval]
            end
            false
          when :postgresql
            return true unless defined?(Legion::Data::Connection)

            # False here is UNCERTAIN, not "old still verified": the pool credentials
            # were already replaced before the test connection ran.
            Legion::Data::Connection.reconnect_with_fresh_creds == true ? true : :uncertain
          when :redis
            return true unless defined?(Legion::Cache)

            cache = Legion::Cache
            result = if cache.respond_to?(:restart)
                       cache.restart
                     elsif cache.respond_to?(:reconnect)
                       cache.reconnect
                     end
            result == true && (!cache.respond_to?(:connected?) || cache.connected?)
          else
            true
          end
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_leases.trigger_reconnect', lease_name: name)
          :uncertain
        end

        # --- renewal and maintenance (this session's loop calls these) ---

        # One maintenance pass: renew approaching leases, reissue non-renewable or
        # expired ones, service pending retries, retire due owned leases.
        def maintain_leases
          leases = @state_mutex.synchronize { @active_leases.to_a.sort_by { |_name, lease| renewal_delay_for(lease: lease) } }
          leases.each do |name, lease|
            break unless lifecycle_current?

            pending = @state_mutex.synchronize { @pending[name] }
            next if pending

            if renewal_delay_for(lease: lease) <= 0
              if lease_renewable?(lease: lease)
                renew_lease(name, lease.dup)
              else
                reissue_lease(name)
              end
            end
          end

          service_pending_retries
          retire_owned_leases
        end

        # Delays for the session's wake computation. Caller holds @state_mutex.
        def lease_maintenance_delays
          now = monotonic_now
          delays = @pending.values.map { |entry| entry[:next_attempt_at] - now }
          @active_leases.each do |name, lease|
            delays << renewal_delay_for(lease: lease) unless @pending.key?(name)
          end
          @owned_leases.each_value do |entry|
            next unless entry[:retired] && !entry[:revoking] && !entry[:terminal]

            delays << (entry[:next_attempt_at] - now)
          end
          delays
        end

        def renew_lease(name, lease, pending: nil, **)
          name = name.to_sym
          with_lease_operation(name: name) do
            return false unless lifecycle_current?
            return false unless lease_operation_current?(name: name, pending: pending, lease: lease)

            raise 'Lease cannot be renewed without an ID' if lease[:lease_id].to_s.empty?

            response = sys_renew(lease_id: lease[:lease_id])
            raise 'Lease renewal did not return a positive TTL' unless response&.lease_duration&.positive?

            apply_renewed_lease(name:, lease:, response:)
          end
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.renew_lease', lease_name: name)
          # A lease Vault will not renew (revoked server-side, not renewable) is
          # replaced with a fresh credential under this session's token.
          return reissue_lease(name) if !e.is_a?(Timeout::Error) && lease[:path]

          schedule_retry(name: name, path: lease[:path], operation: :renew, pending: pending)
          false
        end

        # Records a successful renewal. A renewal that returned rotated
        # credentials switches the consumer like any replacement.
        def apply_renewed_lease(name:, lease:, response:)
          old_data = @state_mutex.synchronize { @lease_cache[name] }
          new_data = response.data.is_a?(Hash) && !response.data.empty? ? response.data : old_data
          now = Time.now
          @state_mutex.synchronize do
            record = @active_leases[name]
            # Same lease record: the maintenance pass passes a dup, and a reissued
            # lease carries a fresh ownership object.
            next false unless record && record[:lease_id] == lease[:lease_id] &&
                              record[:ownership].equal?(lease[:ownership])

            record[:lease_duration] = response.lease_duration
            record[:renewable] = response.renewable?
            record[:expires_at] = now + response.lease_duration
            record[:fetched_at] = now
            @lease_cache[name] = new_data
            @wake.broadcast
          end

          if new_data != old_data && consumer_publish_entitled?
            begin
              Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: new_data)
              outcome = trigger_reconnect(name)
              restore_after_failed_switch(name: name, restore_data: old_data) unless outcome == true
              restore_after_lost_entitlement(name: name) unless consumer_publish_entitled?
            rescue StandardError => e
              handle_exception(e, level: :warn, operation: 'crypt.vault_leases.renew_lease_data_switch', lease_name: name)
            end
          end
          true
        end

        # --- internals (caller conventions noted per method) ---

        # Record-only acquisition: fetch and cache the credential under this
        # session's token. No consumer interaction — see acquire_initial_leases.
        def acquire_lease(name:, path:, pending: nil, lease: nil, **)
          name = name.to_sym
          with_lease_operation(name: name) do
            return false unless lifecycle_current?
            return false unless lease_operation_current?(name: name, pending: pending, lease: lease)

            response = logical_read(path: path)
            raise "Vault returned no lease for #{name}" unless response

            install_lease(name: name, path: path, response: response)
          end
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.acquire_lease', lease_name: name, path: path)
          schedule_retry(name: name, path: path, operation: :acquire, pending: pending, lease: lease)
          false
        end

        # Installs a lease record with no consumer interaction (initial acquisition).
        def install_lease(name:, path:, response:, **)
          name = name.to_sym
          data = response.data
          raise ArgumentError, "Vault returned invalid lease data for #{name}" unless data.is_a?(Hash)

          validate_lease_data!(name: name, data: data)

          now = Time.now
          ttl = response.lease_duration || 0
          ownership = track_ownership(lease_id: response.lease_id)
          record = { lease_id: response.lease_id&.to_s, lease_duration: ttl, renewable: response.renewable?,
                     expires_at: ttl.positive? ? now + ttl : nil, fetched_at: now, path: path, ownership: ownership }

          @state_mutex.synchronize do
            previous_ownership = @active_leases[name]&.dig(:ownership)
            @owned_leases[previous_ownership][:retired] = true if previous_ownership && @owned_leases[previous_ownership]
            @active_leases[name] = record
            @lease_cache[name] = data
            @pending.delete(name)
            @wake.broadcast
          end
          retire_owned_leases
          true
        end

        def track_ownership(lease_id:, **)
          return if lease_id.nil? || lease_id.to_s.empty?

          key = lease_id.to_s
          @state_mutex.synchronize do
            @owned_leases[key] ||= { lease_id: key, retired: false, revoking: false, terminal: false,
                                     attempts: 0, next_attempt_at: 0 }
          end
          key
        end

        def retire_ownership(ownership)
          return unless ownership

          @state_mutex.synchronize { @owned_leases[ownership][:retired] = true if @owned_leases[ownership] }
          retire_owned_leases
        end

        def retire_current_lease(name:)
          name = name.to_sym
          ownership = @state_mutex.synchronize { @active_leases[name]&.dig(:ownership) }
          retire_ownership(ownership)
        end

        def retire_owned_leases(name: nil, deadline: nil, **)
          now = monotonic_now
          keys = @state_mutex.synchronize do
            @owned_leases.filter_map do |key, entry|
              next unless entry[:retired] && !entry[:terminal] && entry[:next_attempt_at] <= now
              next if name && entry[:lease_id] != name.to_s

              key
            end
          end
          keys.each { |key| revoke_owned_lease(key: key, deadline: deadline) }
        end

        # Revokes one owned lease with this session's own client. Returns :revoked,
        # :terminal (403 — token dead or lease gone; recorded, reported once, never
        # retried), or :retry (transient; backoff scheduled).
        def revoke_owned_lease(key:, deadline: nil, **)
          # Defined up front: the rescue clauses reference entry, and an exception
          # inside the synchronize block would otherwise leave it unassigned.
          entry = nil
          entry = @state_mutex.synchronize do
            item = @owned_leases[key]
            return unless item && item[:retired] && !item[:revoking] && !item[:terminal]

            item[:revoking] = true
            item
          end
          return :skipped unless entry

          Legion::Crypt::Vault::Operation.with_timeout(deadline: deadline) { sys_revoke(lease_id: entry[:lease_id]) }
          @state_mutex.synchronize { @owned_leases.delete(key) if @owned_leases[key].equal?(entry) }
          :revoked
        rescue Legion::Crypt::Vault::HTTPClientError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.revoke_owned_lease',
                           lease_id: entry&.[](:lease_id), outcome: 'terminal')
          @state_mutex.synchronize do
            item = @owned_leases[key]
            item[:terminal] = true if item.equal?(entry)
          end
          :terminal
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.revoke_owned_lease',
                           lease_id: entry&.[](:lease_id))
          @state_mutex.synchronize do
            item = @owned_leases[key]
            if item.equal?(entry)
              item[:attempts] = [item[:attempts] + 1, 7].min
              item[:next_attempt_at] = monotonic_now + [2**(item[:attempts] - 1), Legion::Settings[:crypt][:vault][:lease_retry_max]].min
            end
          end
          :retry
        ensure
          @state_mutex.synchronize { entry[:revoking] = false if entry }
        end

        # Marks expired leases terminal (nothing left to manage; Vault expires them
        # side). Called only for dethroned sessions whose token can no longer renew.
        def mark_expired_lease_state
          @state_mutex.synchronize do
            @active_leases.each_value do |lease|
              next if lease_unexpired?(lease: lease)

              entry = @owned_leases[lease[:ownership]]
              entry[:terminal] = true if entry
            end
          end
        end

        # Services the bounded retry queue. Each operation retries exactly what
        # failed, with the same side-effect profile: :renew extends the existing
        # lease, :acquire re-fetches record-only (boot/candidate), :reissue fetches
        # a fresh credential and switches the consumer, :switch re-verifies the
        # already-published credential (a down consumer is retried with the same
        # credential, never a re-fetch).
        def service_pending_retries
          pending = @state_mutex.synchronize { @pending.to_a }
          pending.each do |name, entry|
            break unless lifecycle_current?
            next if entry[:next_attempt_at] > monotonic_now

            lease = @state_mutex.synchronize { @active_leases[name]&.dup }
            case entry[:operation]
            when :renew
              renew_lease(name, lease.dup, pending: entry) if lease_renewable?(lease: lease)
            when :switch
              advance_lease_switch(name: name, pending: entry)
            when :reissue
              reissue_lease(name, path: entry[:path], pending: entry)
            else
              acquire_lease(name: name, path: entry[:path], pending: entry, lease: lease)
            end
          end
        end

        # The credential pair a restore must publish: what the consumer was last
        # VERIFIED on for this lease (recorded on :switched/:restored outcomes), else
        # this session's tracked bootstrap data, else the current settings values
        # (for a candidate whose restore published the previous session's pair, the
        # settings still hold that pair). Never this session's own new data.
        def restore_source_for(name)
          name = name.to_sym
          verified = @state_mutex.synchronize { @consumer_on_data[name] }
          return verified if verified

          bootstrap = bootstrap_lease_data(name)
          return bootstrap if bootstrap

          values = Legion::Crypt::Vault::ReferenceBindings.values_at(name)
          values.empty? ? nil : values
        end

        def record_consumer_on(name, data)
          @state_mutex.synchronize { @consumer_on_data[name.to_sym] = data }
        end

        def lease_definition_path(name)
          definition = @lease_defs[name.to_sym] || @lease_defs[name.to_s]
          return unless definition.is_a?(Hash)

          definition[:path] || definition['path']
        end

        def read_dynamic_lease(path:)
          Legion::Crypt::Vault::Operation.with_timeout { logical_read(path: path) }
        rescue Legion::Crypt::Vault::HTTPError, Faraday::Error, Timeout::Error => e
          # Operational failure only: programming errors propagate, they are not
          # retried-forever lease misses.
          handle_exception(e, level: :warn, operation: 'crypt.vault_leases.read_dynamic_lease', path: path)
          nil
        end

        def schedule_retry(name:, path:, operation: :acquire, pending: nil, lease: nil, **)
          name = name.to_sym
          @state_mutex.synchronize do
            previous = @pending[name]
            return if pending && !previous.equal?(pending)
            return if lease && @active_leases.dig(name, :ownership) != lease[:ownership]

            attempts = previous && previous[:path] == path ? previous[:attempts] : 0
            attempts = [attempts + 1, 7].min
            @pending[name] = { path: path, operation: operation, attempts: attempts,
                               next_attempt_at: monotonic_now + [2**(attempts - 1), Legion::Settings[:crypt][:vault][:lease_retry_max]].min }
            @wake.broadcast
          end
        end

        def with_lease_operation(name:, **, &)
          lock = @state_mutex.synchronize { @lease_locks[name] ||= Mutex.new }
          Legion::Crypt::Vault::Operation.with_timeout { lock.synchronize(&) }
        end

        def lease_operation_current?(name:, pending: nil, lease: nil, **)
          @state_mutex.synchronize do
            return false if pending && !@pending[name].equal?(pending)

            lease.nil? || @active_leases.dig(name, :ownership) == lease[:ownership]
          end
        end

        # Called while holding @state_mutex; expired credentials are never exposed.
        def cached_lease_data(name:)
          lease = @active_leases[name]
          return @lease_cache[name] if lease && lease_unexpired?(lease: lease)

          @lease_cache.delete(name)
          nil
        end

        def lease_unexpired?(lease:, **)
          lease[:expires_at].nil? || lease[:expires_at] > Time.now
        end

        def lease_renewable?(lease:, **)
          lease && lease[:renewable] && lease_unexpired?(lease: lease)
        end

        def lease_valid?(name:, path:, **)
          lease = @active_leases[name.to_sym]
          lease && lease[:path] == path && lease_unexpired?(lease: lease)
        end

        def renewal_delay_for(lease:, **)
          ttl = lease[:lease_duration] || 0
          return lease[:fetched_at] + Legion::Settings[:crypt][:vault][:renewal_check_interval] - Time.now unless ttl.positive?
          return 0 unless lease[:expires_at]

          lease[:expires_at] - Time.now - (ttl * Legion::Settings[:crypt][:vault][:lease_renewal_ratio])
        end

        def validate_lease_data!(name:, data:, **)
          return unless name == :rabbitmq

          username = data[:username] || data['username']
          password = data[:password] || data['password']
          raise 'RabbitMQ lease requires username and password' unless username && password
        end
      end
    end
  end
end
