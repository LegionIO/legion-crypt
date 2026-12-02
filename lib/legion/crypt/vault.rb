# frozen_string_literal: true

require 'concurrent'
require 'legion/logging/helper'
require 'legion/crypt/vault/operation'
require 'legion/crypt/vault/client'
require 'legion/crypt/vault/auth'
require 'legion/crypt/vault/cluster'
require 'legion/crypt/vault/reference_bindings'
require 'legion/crypt/vault/leases'
require 'legion/crypt/vault/session'

module Legion
  module Crypt
    # Single backend entry point for Vault. Owns the session registry — one
    # copy-on-write immutable slot record per cluster ({ active:, candidate:,
    # retiring: }, frozen with its generation and handoff state) — and coordinates
    # the token handoff: mint the successor, wait for verified consumer switches,
    # commit (swap the slot, dethrone the predecessor), or decay at the deadline.
    #
    # External callers never receive a session handle; every call dereferences the
    # active slot at call time. Sessions own their token, client, and leases; this
    # module never reassigns a session's token.
    module Vault
      include Legion::Logging::Helper

      class StaleGenerationError < RuntimeError; end
      class ConfigurationError < RuntimeError; end
      # Retained from the pre-session design's grant-publication guard; the
      # token-bound client makes the guarded condition unrepresentable, but the
      # constant stays part of the public error namespace.
      class GrantRejectedError < RuntimeError; end

      class << self
        include Legion::Logging::Helper

        def slots
          @slots ||= Concurrent::Hash.new
        end

        def registry_mutex
          @registry_mutex ||= Mutex.new
        end

        def slot(cluster_name:)
          slots[resolve(cluster_name)]
        end

        def active_session(cluster_name: nil)
          slot(cluster_name: cluster_name)&.dig(:active)
        end

        def candidate_session(cluster_name:)
          slot(cluster_name: cluster_name)&.dig(:candidate)
        end

        # Leak metric: live sessions across all slots (active + candidate + retiring).
        def live_session_count
          slots.values.sum { |record| record.values_at(:active, :candidate, :retiring).compact.size }
        end

        def resolve(cluster_name)
          cluster_name.nil? ? Legion::Crypt.default_cluster_name : cluster_name.to_sym
        end

        # --- lifecycle ---

        # Starts one session per configured cluster that can authenticate at boot
        # (Kerberos re-auth, or an adopted static token behind a health check).
        # LDAP/JWT clusters wait for an explicit login. Returns false when Vault is
        # disabled or Crypt is stopping.
        def start(mode: nil, **)
          return false if Legion::Crypt.stopping
          return false unless Legion::Settings[:crypt][:vault][:enabled]

          default = Legion::Crypt.default_cluster_name
          lease_defs = lease_definitions_for_mode(leases: Legion::Settings[:crypt][:vault][:leases], mode: mode)
          configs = Legion::Crypt.clusters.empty? ? { nil => Legion::Settings[:crypt][:vault] } : Legion::Crypt.clusters

          configs.each_key do |name|
            session = begin_boot_session(cluster_name: name, lease_defs: name == default ? lease_defs : {})
            next if session.nil?

            install_active(cluster_name: name, session: session)
          end
          true
        end

        # Stops and destroys every live session under one shared deadline: per
        # session, stop the loop, revoke its leases, revoke its minted token, close
        # its client, and deregister. A 403 revocation is terminal and reported.
        # Returns true only when no session remains tracked.
        def shutdown(deadline: nil, **)
          return true if slots.values.all? { |record| record.values_at(:active, :candidate, :retiring).compact.empty? }

          deadline ||= ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) + Legion::Settings[:crypt][:vault][:shutdown_timeout]
          first = registry_mutex.synchronize do
            next true if @shutdown_started

            @shutdown_started = true
            false
          end
          return true if first

          sessions = shutdown_sessions
          request_shutdown_stops(sessions)
          incomplete = destroy_shutdown_sessions(sessions, deadline:)

          complete = live_session_count.zero? && incomplete.empty?
          if complete
            log.info 'Vault shutdown complete'
          else
            log.error "Vault shutdown incomplete: #{live_session_count} session(s) remain (#{incomplete.uniq.join(', ') || 'deadline exhausted'})"
          end
          complete
        end

        # Legacy actor seam: session loops own all renewal; this returns nothing to do.
        def renew_sessions(**)
          []
        end

        # --- session construction ---

        # Mints a session: constructs it (connection only) and activates it — the
        # strategy authenticates THROUGH the session and the resulting grant is
        # installed as its one and only token. The rotation maximum is derived from
        # Vault (see Session#finalize_rotation_max). Returned activated but not
        # started; the caller installs the slot and starts it. Raises
        # AuthError/FAILURES (operational).
        def mint_session(cluster_name:, auth_method:, lease_defs: {}, login: nil, **)
          strategy = auth_strategy(cluster_name:, auth_method:)
          session = Legion::Crypt::Vault::Session.new(cluster_name: cluster_name, auth_method: auth_method,
                                                      lease_defs: lease_defs, minted: true,
                                                      **Legion::Crypt.resolve_connection(cluster_name: cluster_name))
          session.activate!(auth: strategy, login: login)
          session
        end

        # Adopts a pre-configured (static) token: never minted, never revoked on
        # shutdown. Its TTL/renewability/maximum come from lookup-self; a 403
        # lookup fails the adopt (invalid token).
        def adopt_session(cluster_name:, token:, lease_defs:)
          session = Legion::Crypt::Vault::Session.new(cluster_name: cluster_name, auth_method: 'token',
                                                      lease_defs: lease_defs, minted: false,
                                                      **Legion::Crypt.resolve_connection(cluster_name: cluster_name))
          session.activate!(token: token)
          session
        end

        def auth_strategy(cluster_name:, auth_method:)
          case auth_method.to_s
          when 'kerberos' then Legion::Crypt::Vault::Auth::Kerberos.new(cluster_name: cluster_name)
          when 'ldap'     then Legion::Crypt::Vault::Auth::LDAP.new(cluster_name: cluster_name)
          when 'jwt'      then Legion::Crypt::Vault::Auth::JWT.new(cluster_name: cluster_name)
          else
            raise ArgumentError, "unsupported Vault auth_method: #{auth_method.inspect}"
          end
        end

        # --- explicit login ---

        # Explicit LDAP/JWT login: mints a session with the new token. When the
        # cluster has no active session it becomes active immediately (consumers
        # switch at acquisition for the default cluster). When an active session
        # exists on the default cluster it becomes the candidate and the staged
        # handoff completes the replacement; on a lease-free named cluster it
        # replaces the old session directly (whose MINTED token is revoked by its
        # own destruction; adopted static tokens are never revoked). A failed login
        # raises to the caller and leaves the old session active. Returns the grant
        # hash (the pre-1.6.0 ldap_login contract).
        def ldap_login(cluster_name:, username: nil, password: nil, jwt: nil, **)
          name = resolve(cluster_name)
          config = cluster_config(cluster_name: cluster_name)
          auth_method = config[:auth_method]&.to_s
          raise ArgumentError, "unsupported Vault auth_method: #{auth_method.inspect}" unless %w[ldap jwt].include?(auth_method)

          login = auth_method == 'jwt' ? { jwt: jwt } : { username: username, password: password }
          default_cluster = name == Legion::Crypt.default_cluster_name
          lease_defs = default_cluster ? lease_definitions_for_mode(leases: Legion::Settings[:crypt][:vault][:leases], mode: nil) : {}

          session = mint_session(cluster_name: cluster_name, lease_defs: lease_defs, auth_method: auth_method, login: login)
          if default_cluster && slots[name]&.dig(:active)
            stage_login_candidate(name:, session:)
          else
            commit_login_replacement(name:, cluster_name:, session:, default_cluster:)
          end
          session.grant_hash
        end

        # --- handoff coordination (called by sessions) ---

        # Mints the successor for the cluster (idempotent: an existing candidate
        # satisfies the request). Returns true (candidate exists), :failed
        # (transient — the requester backs off and retries), or :config_error
        # (no validated maximum — rotation is unavailable for this cluster).
        def request_successor(cluster_name:, requester:, **)
          name = resolve(cluster_name)
          record = slots[name]
          return true if record&.dig(:candidate)
          return :failed unless record&.dig(:active).equal?(requester)

          auth_method = cluster_config(cluster_name: cluster_name)[:auth_method]&.to_s
          session = mint_successor(cluster_name:, lease_defs: requester.effective_lease_defs, auth_method: auth_method,
                                   cluster_label: name || 'default')
          return :failed if session.nil?
          return session unless session.is_a?(Legion::Crypt::Vault::Session)

          outcome = registry_mutex.synchronize do
            current = slots[name]
            next :exists if current&.dig(:candidate)

            slots[name] = current.merge(candidate: session, generation: current[:generation] + 1,
                                        handoff_in_progress: true).freeze
            :installed
          end
          if outcome == :installed
            session.start # record-only acquisition; the staged handoff switches consumers
            log.info "Vault candidate session minted cluster=#{name || 'default'}"
          else
            session.destroy_everything!
          end
          true
        end

        # Mints the successor session. Returns the session, or :config_error /
        # :failed when minting is unavailable (logged under cluster_label).
        def mint_successor(cluster_name:, lease_defs:, auth_method:, cluster_label:)
          mint_session(cluster_name: cluster_name, lease_defs: lease_defs, auth_method: auth_method)
        rescue Legion::Crypt::Vault::ConfigurationError => e
          handle_exception(e, level: :error, operation: 'crypt.vault.request_successor', cluster_name: cluster_label)
          :config_error
        rescue Legion::Crypt::Vault::Auth::AuthError, *Legion::Crypt::Vault::Session::FAILURES => e
          handle_exception(e, level: :error, operation: 'crypt.vault.request_successor', cluster_name: cluster_label)
          :failed
        end

        # Commits the handoff: one guarded CoW slot swap. `forced: true` (deadline
        # promotion) best-effort finishes unswitched leases first; their stragglers
        # coast on previous credentials until those leases expire.
        def request_commit(cluster_name:, candidate:, forced: false, **)
          name = resolve(cluster_name)
          record = slots[name]
          return false unless record&.dig(:candidate).equal?(candidate) && record[:handoff_in_progress]
          return false unless forced || candidate.all_switched?

          candidate.finish_remaining_switches if forced

          old_active = nil
          committed = registry_mutex.synchronize do
            current = slots[name]
            return false unless current&.dig(:candidate).equal?(candidate) && current[:handoff_in_progress]

            old_active = current[:active]
            # deferred_reissues is intentionally NOT cleared here: the drain that
            # follows the swap consumes (and clears) the queue. Clearing it in the
            # swap would hand the drain an empty queue.
            slots[name] = current.merge(active: candidate, candidate: nil, retiring: old_active,
                                        handoff_in_progress: false,
                                        generation: current[:generation] + 1).freeze
            true
          end
          return false unless committed

          candidate.activated
          publish_grant_state(cluster_name: cluster_name, session: candidate)
          old_active&.dethroned(decayed: old_active.token_dead?)
          drain_deferred_reissues(cluster_name: cluster_name, active: candidate)

          if forced
            log.warn "Vault handoff promoted at deadline cluster=#{name || 'default'} (unverified switches remain; stragglers coast)"
          else
            log.info "Vault handoff committed cluster=#{name || 'default'}"
          end
          true
        end

        # A's deadline: promote the candidate (forced commit) if one exists.
        def request_promotion(cluster_name:, **)
          name = resolve(cluster_name)
          candidate = slots[name]&.dig(:candidate)
          return false if candidate.nil?

          request_commit(cluster_name: cluster_name, candidate: candidate, forced: true)
        end

        # The sessions that may drive the consumer (publish + rebuild): the
        # candidate while its handoff is in flight, the active session while no
        # handoff is in flight, and sessions outside the registry (standalone —
        # no handoff state exists for them). A superseded active — handoff in
        # flight with a live candidate — keeps its own records but stops driving,
        # so a rotated renewal on the old session cannot undo the candidate's
        # verified switch.
        def publish_entitled?(cluster_name:, session:, **)
          registry_mutex.synchronize do
            current = slots[resolve(cluster_name)]
            return true if current.nil?
            return true if current[:candidate].equal?(session)

            current[:active].equal?(session) && !current[:handoff_in_progress]
          end
        end

        # B's deadline with no consumer on B: drop the candidate slot; the caller
        # then self-terminates.
        def drop_candidate(cluster_name:, session:, **)
          name = resolve(cluster_name)
          registry_mutex.synchronize do
            current = slots[name]
            return false unless current&.dig(:candidate).equal?(session)

            slots[name] = current.merge(candidate: nil, handoff_in_progress: false, deferred_reissues: [],
                                        generation: current[:generation] + 1).freeze
          end
          true
        end

        # Removes a destroyed session from whichever slot still references it.
        def deregister(cluster_name:, session:, **)
          name = resolve(cluster_name)
          registry_mutex.synchronize do
            current = slots[name]
            return unless current

            replacements = {}
            %i[active candidate retiring].each do |slot|
              replacements[slot] = nil if current[slot].equal?(session)
            end
            return if replacements.empty?

            slots[name] = current.merge(replacements,
                                        handoff_in_progress: replacements.key?(:candidate) ? false : current[:handoff_in_progress],
                                        generation:          current[:generation] + 1).freeze
          end
        end

        # --- grant state publication (settings projection) ---

        # Publishes the session's grant state into the cluster config (the
        # operator-facing connected/token/lease view). No client token mutation:
        # the session's client was constructed with its token.
        def publish_grant_state(cluster_name:, session:)
          config = cluster_config(cluster_name:)
          grant = session.grant_hash
          return unless grant

          expires_at = session.expires_at
          connected = expires_at.nil? || expires_at > Time.now
          config.merge!(token: grant[:token], lease_duration: grant[:lease_duration], renewable: grant[:renewable],
                        expires_at: expires_at, connected: connected, relogin_required: !connected,
                        auth_method: session.auth_method)
          sync_connected_flag
          expires_at
        end

        def disconnect_grant_state(cluster_name:, session:, relogin_required:)
          config = cluster_config(cluster_name:)
          token = session&.token
          return if token.nil? || config[:token] != token

          config.merge!(connected: false, relogin_required: relogin_required)
          sync_connected_flag
        end

        def sync_connected_flag
          vault = Legion::Settings[:crypt][:vault]
          return if vault[:clusters].empty?

          now = Time.now
          vault[:connected] = vault[:clusters].values.any? do |config|
            config[:token] && config[:connected] && !config[:relogin_required] &&
              (!config[:expires_at] || config[:expires_at] > now)
          end
        end

        # --- external entry points ---

        # Compatibility reissue entry (LeaseManager, the data auth-failure hook).
        # During an in-flight handoff the request is queued/coalesced and false is
        # returned under the existing Boolean contract; the queue drains against the
        # session active after commit or rollback.
        def reissue_requested(name, **)
          name = name.to_sym
          record = slots[Legion::Crypt.default_cluster_name]
          session = record&.dig(:active)
          return false if session.nil? || session.destroyed?

          if record[:handoff_in_progress]
            defer_reissue(name)
            false
          else
            session.reissue_lease(name)
          end
        end

        def defer_reissue(name, **)
          name = name.to_sym
          default = Legion::Crypt.default_cluster_name
          accepted = registry_mutex.synchronize do
            current = slots[default]
            return false unless current && current[:handoff_in_progress]
            return false if current[:deferred_reissues].include?(name)

            slots[default] = current.merge(deferred_reissues: current[:deferred_reissues] + [name],
                                           generation:        current[:generation] + 1).freeze
            true
          end
          accepted == true
        end

        # Resolver contract. Rejected with StaleGenerationError while a handoff is
        # in flight: the active session is about to change, and publishing values
        # read from it now would race the commit.
        def update_settings_refs(settings:, publish: nil, &)
          raise ArgumentError, 'Settings reference preparation requires a block' unless block_given?

          record = slots[Legion::Crypt.default_cluster_name]
          raise StaleGenerationError, 'Settings reference publication rejected during an in-flight lease handoff' if record&.dig(:handoff_in_progress)

          session = record&.dig(:active)
          reader = ->(name:, key:) { session&.fetch(name, key) }
          Legion::Crypt::Vault::ReferenceBindings.update_settings_refs(settings: settings, publish: publish, reader: reader, &)
        end

        def active_lease_value(name, key, **)
          active_session(cluster_name: nil)&.fetch(name, key)
        end

        def active_lease_data(cluster_name:, name:)
          active_session(cluster_name: cluster_name)&.lease_data(name)
        end

        # Compatibility delegate for mTLS/entity helpers: the active session IS the
        # Vault HTTP endpoint (it includes Vault::Client), so callers get
        # `.logical_read`/`.kv_read`/`.sys_renew`/`.token` directly from it.
        def vault_client(cluster_name = nil, **)
          active_session(cluster_name: cluster_name)
        end

        # --- KV routing (active slot only) ---

        def read(path, type = nil, cluster_name: nil, **)
          session = route_session(cluster_name:)
          full_path = type.nil? || type.to_s.empty? ? path : "#{type}/#{path}"
          lease = session.logical_read(path: full_path)
          return if lease.nil?

          lease.data && unwrap_kv_v2(lease.data, full_path)
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault.read', path: full_path)
          raise
        end

        def get(path, cluster_name: nil, **)
          session = route_session(cluster_name:)
          result = session.kv_read(mount: Legion::Settings[:crypt][:vault][:kv_path], path: path)
          return if result.nil?

          result.data
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault.get', path: path)
          raise
        end

        def write(path, cluster_name: nil, **hash)
          session = route_session(cluster_name:)
          session.kv_write(mount: Legion::Settings[:crypt][:vault][:kv_path], path: path, data: hash)
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault.write', path: path)
          raise
        end

        def delete(path, cluster_name: nil, **)
          session = route_session(cluster_name:)
          session.logical_delete(path: path)
          { success: true, path: path }
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault.delete', path: path)
          { success: false, path: path, error: e.message }
        end

        def exist?(path, cluster_name: nil, **)
          session = route_session(cluster_name:)
          !session.kv_read_metadata(mount: Legion::Settings[:crypt][:vault][:kv_path], path: path).nil?
        end

        def vault_healthy?(**)
          session = active_session(cluster_name: nil)
          return false if session.nil?

          session.health_initialized?
        end

        def vault_exists?(name)
          session = active_session(cluster_name: nil)
          return false if session.nil?

          session.mounts.key?(name.to_sym)
        end

        # Legacy entry point: boot (start) owns connection establishment.
        def connect_vault
          Legion::Settings[:crypt][:vault][:connected] == true
        end

        private

        # All live sessions across every slot (active, candidate, retiring).
        def shutdown_sessions
          slots.values
               .filter_map { |record| record.values_at(:active, :candidate, :retiring).compact }
               .flatten
               .uniq
        end

        def request_shutdown_stops(sessions)
          sessions.each do |session|
            session.request_stop
          rescue StandardError => e
            handle_exception(e, level: :error, operation: 'crypt.vault.shutdown_request_stop',
                               cluster_name: session.cluster_name || 'default')
          end
        end

        # Destroys each session under the shared deadline; returns the cluster
        # labels of sessions that could not be destroyed.
        def destroy_shutdown_sessions(sessions, deadline:)
          incomplete = []
          sessions.each do |session|
            break if monotonic_now >= deadline

            session.destroy_everything!(deadline: deadline)
          rescue StandardError => e
            handle_exception(e, level: :error, operation: 'crypt.vault.shutdown_session',
                               cluster_name: session.cluster_name || 'default')
            incomplete << (session.cluster_name || 'default')
          end
          incomplete
        end

        # A default-cluster login with an incumbent active session: the incumbent
        # may still hold consumer leases, so stage the new session as candidate
        # and let the staged handoff complete the replacement.
        def stage_login_candidate(name:, session:)
          registry_mutex.synchronize do
            current = slots[name]
            slots[name] = current.merge(candidate: session, handoff_in_progress: true,
                                        generation: current[:generation] + 1).freeze
          end
          session.start
          log.info "Vault login staged as candidate cluster=#{name || 'default'}"
        end

        # A login with no incumbent to stage against: swap the active slot to the
        # new session, switch the live consumers to its credentials, and dethrone
        # the old session. Rolls back when a healthy consumer rejects the new
        # credentials.
        def commit_login_replacement(name:, cluster_name:, session:, default_cluster:)
          old_active = registry_mutex.synchronize do
            current = slots[name] || default_slot_record
            slots[name] = current.merge(active: session, candidate: nil, retiring: current[:active],
                                        handoff_in_progress: false, deferred_reissues: [],
                                        generation: current[:generation] + 1).freeze
            current[:active]
          end
          # Direct install into the ACTIVE slot (no candidate staging): the
          # replacement's role is :active from its first maintenance tick.
          session.activated
          publish_grant_state(cluster_name: cluster_name, session: session)
          session.start(switch_consumers: default_cluster)
          rejected = default_cluster && old_active && session.any_consumer_on_previous?
          rollback_login_replacement(name:, cluster_name:, session:, old_active:) if rejected
          old_active&.dethroned(decayed: false)
          log.info "Vault login committed cluster=#{name || 'default'}"
        end

        # A healthy consumer rejected the new credentials and is verified on the
        # old ones. Dethroning the old session would revoke its token and strand
        # the consumer — roll the replacement back instead.
        def rollback_login_replacement(name:, cluster_name:, session:, old_active:)
          session.destroy_everything!
          registry_mutex.synchronize do
            current = slots[name]
            if current&.dig(:active).equal?(session)
              slots[name] = current.merge(active: old_active, retiring: nil,
                                          generation: current[:generation] + 1).freeze
            end
          end
          publish_grant_state(cluster_name: cluster_name, session: old_active)
          raise 'Vault login rolled back: a consumer rejected the new credentials; the previous session remains active'
        end

        def route_session(cluster_name:)
          if cluster_name
            session = active_session(cluster_name: cluster_name.to_sym)
            raise ArgumentError, "Vault cluster not connected: #{cluster_name}" if session.nil?

          else
            # Legacy single-cluster boot installs its session in the nil slot;
            # with clusters configured the selection comes from the published
            # connected state.
            session = active_session(cluster_name: nil)
            if session.nil?
              selected = Legion::Crypt.selected_connected_cluster_name
              raise ArgumentError, 'Vault cluster not connected' if selected.nil?

              session = active_session(cluster_name: selected)
              raise ArgumentError, 'Vault cluster not connected' if session.nil?
            end
          end
          session
        end

        # Kerberos and static-token clusters boot a session now; LDAP/JWT
        # clusters return nil and wait for an explicit login.
        def begin_boot_session(cluster_name:, lease_defs:)
          config = cluster_config(cluster_name:)
          auth_method = config[:auth_method]&.to_s
          case auth_method
          when 'kerberos'
            mint_session(cluster_name: cluster_name, lease_defs: lease_defs, auth_method: auth_method)
          # 'token' is the auth_method the published grant state records for an
          # adopted session; an in-process re-boot re-adopts the live token.
          when nil, '', 'token'
            token = config[:token]
            return nil if token.nil?

            return adopt_session(cluster_name: cluster_name, token: token, lease_defs: lease_defs) if Legion::Crypt.cluster_healthy?(cluster_name: cluster_name)

            config.merge!(connected: false, relogin_required: false)
            nil
          end
        rescue NameError
          raise # programming error — never swallowed as a Vault outage
        rescue Legion::Crypt::Vault::ConfigurationError,
               Legion::Crypt::Vault::Auth::AuthError, *Legion::Crypt::Vault::Session::FAILURES => e
          handle_exception(e, level: :error, operation: 'crypt.vault.boot_session', cluster_name: cluster_name || 'default')
          nil
        end

        def cluster_config(cluster_name:)
          cluster_name.nil? ? Legion::Settings[:crypt][:vault] : Legion::Crypt.clusters.fetch(cluster_name)
        end

        def install_active(cluster_name:, session:)
          name = resolve(cluster_name)
          registry_mutex.synchronize do
            record = slots[name] || default_slot_record
            raise 'Vault cluster already has an active session' if record[:active]

            slots[name] = record.merge(active: session, generation: record[:generation] + 1).freeze
          end
          # The session holds the ACTIVE slot: its role is :active from the first
          # maintenance tick (rotation and token-dead recovery live in that branch).
          session.activated
          publish_grant_state(cluster_name: cluster_name, session: session)
          # Record-only start: boot consumers read their credentials from settings
          # at their own setup (the resolver resolves lease:// against this
          # session's cache). There is no running consumer to rebuild at boot.
          session.start
          log.info "Vault session active cluster=#{name || 'default'} minted=#{session.minted?}"
          session
        end

        def default_slot_record
          { active: nil, candidate: nil, retiring: nil, generation: 1,
            handoff_in_progress: false, deferred_reissues: [] }.freeze
        end

        def drain_deferred_reissues(cluster_name:, active:)
          name = resolve(cluster_name)
          queued = registry_mutex.synchronize do
            current = slots[name]
            next current[:deferred_reissues] if current[:deferred_reissues].empty?

            slots[name] = current.merge(deferred_reissues: [], generation: current[:generation] + 1).freeze
            current[:deferred_reissues]
          end
          queued.each { |lease_name| active.reissue_lease(lease_name) }
        end

        def lease_definitions_for_mode(leases:, mode:)
          role = { infra: 'infra' }[mode]
          return leases unless role

          postgresql_key = leases.key?(:postgresql) ? :postgresql : 'postgresql'
          definition = leases[postgresql_key]
          return leases unless definition.is_a?(Hash)

          path_key = definition.key?(:path) ? :path : 'path'
          leases.merge(postgresql_key => definition.merge(path_key => "postgresql/creds/#{role}"))
        end

        def unwrap_kv_v2(data, _full_path)
          return data unless data.is_a?(Hash) && data.key?(:data) && data[:data].is_a?(Hash) && data.key?(:metadata)

          data[:data]
        end

        def monotonic_now
          ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
        end
      end

      at_exit do
        Legion::Crypt::Vault.shutdown
      rescue StandardError => e
        Legion::Crypt::Vault.handle_exception(e, level: :warn, operation: 'crypt.vault.at_exit_shutdown')
      end
    end
  end
end
