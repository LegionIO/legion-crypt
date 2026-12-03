# frozen_string_literal: true

require 'time'
require 'faraday'
require 'legion/logging/helper'
require 'legion/crypt/vault/client'
require 'legion/crypt/vault/auth'
require 'legion/crypt/vault/leases'
require 'legion/crypt/vault/operation'

module Legion
  module Crypt
    module Vault
      # One issued token and its lifetime. The session is the token's single home —
      # set exactly once via install_grant! from the completed auth grant, with no
      # setter — and it IS the Vault HTTP endpoint: the included Vault::Client module
      # makes requests with `opts[:token]` or the session's own token. It owns the
      # leases issued under that token and one bounded maintenance loop that renews
      # the token, renews/reissues its leases, and drives the handoff to (or from)
      # its successor. A replacement token is another Session.
      class Session
        include Legion::Logging::Helper
        include Legion::Crypt::Vault::Client
        include Legion::Crypt::Vault::Leases

        MINIMUM_WAIT = 0.01
        # Operational policy (renewal ratio, backoffs, check interval, handoff
        # budget, extension epsilon) is registered under crypt.vault — see
        # Legion::Crypt::Settings.vault.
        FAILURES = [IOError, SystemCallError, Timeout::Error, Faraday::Error,
                    Legion::Crypt::Vault::HTTPError].freeze

        attr_reader :cluster_name, :lease_defs, :auth_method, :issued_at, :token_max_ttl

        # The leases this session actually owns: the boot definitions plus any lease
        # acquired through reissue (e.g. the identity RMQ swap). Successors are minted
        # with this set so no owned lease is left behind at the handoff.
        def effective_lease_defs
          @state_mutex.synchronize { @effective_defs.dup }
        end

        # Construction configures the HTTP wrapper only — no token yet. The token
        # enters exactly once, through activate!, before the lifecycle starts.
        def initialize(cluster_name:, address:, namespace: nil, timeout: nil, tls: {},
                       auth_method: nil, lease_defs: {}, minted: false, issued_at: Time.now, **)
          vault_client_configure(address: address, namespace: namespace, timeout: timeout, tls: tls)
          @cluster_name = cluster_name
          @auth_method = auth_method
          @lease_defs = lease_defs
          @minted = minted
          @issued_at = issued_at
          @token = nil
          @grant = nil
          @token_max_ttl = nil
          @lease_duration = 0
          @renewable = false
          @expires_at = nil
          @rejected = false
          @dethroned = false
          @decayed = false
          @activated = false
          @stop = false
          @closing = false
          @destroyed = false
          @started = false
          @running = false
          @generation = 0
          @thread = nil
          @state_mutex = Mutex.new
          @wake = ConditionVariable.new
          # Monotonic anchor for the rotation clock (wall-clock issued_at is not
          # comparable to CLOCK_MONOTONIC).
          @issued_monotonic = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
          # Lease state (the included Leases module acts on these). Install
          # transactions are serialized by ReferenceBindings' mutex, which also
          # guards the settings-reference registry.
          @active_leases = {}
          @lease_cache = {}
          @owned_leases = {}
          @bootstrap_leases = {}
          @consumer_on_data = {}
          @effective_defs = @lease_defs.dup
          @pending = {}
          @lease_locks = {}
          # Handoff state (this session as candidate B).
          @lease_states = {}
          @switch_attempts = {}
          @switch_next_attempt = {}
          # Successor state (this session as active A).
          @successor_requested = false
          @rotation_unavailable = false
          @next_mint_attempt = 0
          @mint_backoff = Legion::Settings[:crypt][:vault][:mint_backoff_initial]
          @promotion_requested = false
          @renew_backoff = Legion::Settings[:crypt][:vault][:mint_backoff_initial]
          @next_renew_attempt = 0
          @renewal_capped = false
          @rotation_budget = 0
        end

        # --- lifecycle ---

        # The one and only token path for this session. Exactly one of:
        #   activate!(auth: strategy, login: { ... })  — minted (Kerberos/LDAP/JWT):
        #     the strategy makes its login call THROUGH this session, and the grant it
        #     returns is installed as this session's token.
        #   activate!(token: 's....')                  — adopted static token: never
        #     minted here, never revoked on shutdown.
        # Installs the grant (the single token write), then derives the rotation
        # maximum from Vault (auth response, lookup-self, mount, policies — see
        # finalize_rotation_max). Raises AuthError/FAILURES (operational).
        def activate!(auth: nil, token: nil, login: nil, **)
          @state_mutex.synchronize do
            raise 'Vault session already activated' if @token || @started
          end

          if token
            lookup = adopted_token_lookup(token)
            grant = adopted_grant(token, lookup)
          else
            grant = auth.authenticate(host: self, **(login || {}))
            raise Legion::Crypt::Vault::Auth::AuthError, 'Vault auth returned no grant' if grant.nil? || grant.client_token.nil?

            lookup = safe_token_lookup(token: grant.client_token)
          end

          install_grant(grant)
          finalize_rotation_max(lookup)
          log.info "Vault session activated cluster=#{label} minted=#{@minted} max_ttl=#{@token_max_ttl || 'unknown'}"
        end

        # switch_consumers: true when a LIVE consumer exists and must move to this
        # session's credentials (login replacement): after the record-only
        # acquisition, one switch pass publishes each pair and rebuilds the
        # consumer (verify, restore on failure, backoff-retry the rest). Boot and
        # candidate starts are record-only: boot consumers read their credentials
        # from settings at their own setup (the resolver), and a candidate's loop
        # switches consumers at cutover — never at acquisition.
        def start(switch_consumers: false, **)
          return false unless begin_lifecycle

          acquire_initial_leases(definitions: @lease_defs) unless @lease_defs.empty?
          run_switch_pass if switch_consumers
          start_maintenance
          true
        end

        # Idempotent terminal transition: stop the loop, revoke this session's leases
        # with its own token, revoke its minted token, close its client, clear state,
        # and deregister from the Vault registry. Failures are reported, never raised;
        # state is cleared regardless. @destroyed is set only after the wire cleanup —
        # the client's destroyed? guard must keep the revocation calls themselves
        # usable until the client is closed.
        def destroy_everything!(deadline: nil, **)
          # Check-and-set: only the first caller runs the terminal cleanup.
          @state_mutex.synchronize do
            return if @closing || @destroyed

            @closing = true
            @stop = true
            @running = false
            @generation += 1
            @wake.broadcast
          end

          thread = @state_mutex.synchronize { @thread }
          if thread && thread != Thread.current && thread.alive?
            begin
              Legion::Crypt::Vault::Operation.with_timeout(deadline: deadline) { thread.join }
            rescue StandardError => e
              handle_exception(e, level: :warn, operation: 'crypt.vault_session.destroy_join', cluster_name: label)
            end
          end

          revoked, unrevoked = shutdown_leases(deadline: deadline)
          token_revoked = revoke_token_now(deadline: deadline) if @minted
          vault_client_shutdown
          @state_mutex.synchronize do
            @destroyed = true
            @active_leases.clear
            @lease_cache.clear
            @consumer_on_data.clear
            @pending.clear
            @lease_locks.clear
            @thread = nil
            @wake.broadcast
          end
          Legion::Crypt::Vault.deregister(cluster_name: @cluster_name, session: self)

          if unrevoked.zero? && (@minted ? token_revoked : true)
            log.info "Vault session destroyed cluster=#{label} leases_revoked=#{revoked} token_revoked=#{@minted ? token_revoked : 'n/a'}"
          else
            log.error "Vault session destroyed with incomplete cleanup cluster=#{label} leases_revoked=#{revoked} " \
                      "leases_unrevoked=#{unrevoked} token_revoked=#{@minted ? token_revoked : 'n/a'}"
          end
          true
        end

        def request_stop
          @state_mutex.synchronize do
            @stop = true
            @running = false
            @generation += 1
            @wake.broadcast
          end
          nil
        end

        # --- state queries (facade and loop) ---

        def destroyed?
          @state_mutex.synchronize { @destroyed }
        end

        def stopped?
          @state_mutex.synchronize { @stop }
        end

        def running?
          @state_mutex.synchronize { @thread&.alive? == true }
        end

        def principal
          @state_mutex.synchronize { @grant&.metadata&.dig(:username) }
        end

        # The token's single home: set once by activate!, no setter, read lock-free
        # (it never changes after installation).
        attr_reader :token

        def inspect
          "#<Legion::Crypt::Vault::Session cluster=#{label}>"
        end

        def minted?
          @minted
        end

        def grant_hash
          g = @grant
          return unless g

          { token: @token, lease_duration: g.lease_duration, renewable: g.renewable?,
            policies: g.policies, metadata: g.metadata }
        end

        def token_dead?
          @state_mutex.synchronize { token_dead_state? }
        end

        # Caller holds @state_mutex (token_dead? and terminal_state? both do —
        # the mutex is non-reentrant).
        def token_dead_state?
          @rejected || (@expires_at && @expires_at <= Time.now)
        end

        def expires_at
          @state_mutex.synchronize { @expires_at }
        end

        # Candidate handoff summaries for the facade's commit decisions.
        def all_switched?
          @state_mutex.synchronize do
            @effective_defs.keys.map(&:to_sym).all? { |name| @lease_states[name] == :switched }
          end
        end

        def consumer_dependent?
          @state_mutex.synchronize { @lease_states.values.intersect?(%i[switched uncertain]) }
        end

        def lease_state(name)
          @state_mutex.synchronize { @lease_states[name.to_sym] }
        end

        # True when any lease's switch was REJECTED by a healthy consumer (verified
        # back on the previous credential). For a login replacement that means the
        # old session's credentials are the only working ones — the replacement must
        # fail rather than dethrone the old session and strand the consumer.
        def any_consumer_on_previous?
          @state_mutex.synchronize { @lease_states.values.any? { |state| state == :restored } }
        end

        # --- facade-driven role transitions ---

        def dethroned(decayed: false)
          @state_mutex.synchronize do
            @dethroned = true
            @decayed = decayed
            @wake.broadcast
          end
        end

        def activated
          @state_mutex.synchronize { @activated = true }
        end

        # Consumer-driving gate (see Legion::Crypt::Vault.publish_entitled?): the
        # candidate while its handoff is in flight, the active session while no
        # handoff is in flight. A superseded active fails this during the handoff
        # window even though it is not yet dethroned.
        def consumer_publish_entitled?
          Legion::Crypt::Vault.publish_entitled?(cluster_name: @cluster_name, session: self)
        end

        # Lock-free: the role flags are plain booleans; a torn read costs at most
        # one scheduling tick. (A synchronized version would deadlock inside
        # next_wake_delay, which already holds the state mutex.)
        def role
          return :retiring if @dethroned

          @activated ? :active : :candidate
        end

        # Forced-commit path (deadline promotion): best-effort publish + rebuild for
        # every lease not verified switched. Results do not block the commit;
        # stragglers coast on their previous credentials until those leases expire.
        # Facade-driven (Vault.request_commit), hence public alongside dethroned/activated.
        def finish_remaining_switches
          @effective_defs.keys.map(&:to_sym).each do |name|
            break unless lifecycle_current?
            next unless @state_mutex.synchronize { @lease_states[name] } != :switched

            data = lease_data(name)
            next unless data

            begin
              Legion::Crypt::Vault::ReferenceBindings.publish(name: name, data: data)
              outcome = trigger_reconnect(name)
              @state_mutex.synchronize { @lease_states[name] = outcome == true ? :switched : :uncertain }
              record_consumer_on(name, data) if outcome == true
            rescue StandardError => e
              handle_exception(e, level: :warn, operation: 'crypt.vault_session.finish_switch', lease_name: name)
            end
          end
        end

        private

        # One pass over this session's leases: publish each pair and switch the
        # running consumer to it. Failures are not fatal — the pending-retry queue
        # re-drives them on backoff (re-verify, not re-fetch).
        def run_switch_pass
          @lease_defs.keys.map(&:to_sym).each do |name|
            break unless lifecycle_current?

            advance_lease_switch(name: name)
          end
        end

        # --- activation internals (called only by activate!) ---

        # The one and only token write in this object's life.
        def install_grant(grant)
          @state_mutex.synchronize do
            raise 'Vault session token already installed' if @token
            raise 'Vault session lifecycle already started' if @started

            @token = grant.client_token
            @grant = grant
            @lease_duration = grant.lease_duration.to_f
            @renewable = grant.renewable?
            @expires_at = @lease_duration.positive? ? @issued_at + @lease_duration : nil
          end
        end

        # Adopted (static) token: TTL/renewability come from lookup-self when
        # available, else the operator config. A 403 means the configured token is
        # invalid/expired — the adopt fails. Other lookup failures fall back to config.
        def adopted_token_lookup(token)
          token_lookup(token: token)
        rescue Legion::Crypt::Vault::HTTPClientError => e
          raise if e.code == 403

          handle_exception(e, level: :warn, operation: 'crypt.vault_session.token_lookup', cluster_name: label)
          nil
        rescue *FAILURES => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_session.token_lookup', cluster_name: label)
          nil
        end

        def adopted_grant(token, lookup)
          config = cluster_config
          data = lookup || {}
          lease_duration = data[:ttl] || config[:lease_duration] || 0
          renewable = data.key?(:renewable) ? data[:renewable] == true : config[:renewable] == true
          Legion::Crypt::Vault::Grant.new(data: { client_token:   token,
                                                  lease_duration: lease_duration,
                                                  renewable:      renewable })
        end

        # Minted path: the token is fresh from auth, so a lookup failure is
        # operational (warn; the rotation maximum then derives from the mount/policy
        # caps or the system default).
        def safe_token_lookup(token:)
          token_lookup(token: token)
        rescue *FAILURES => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_session.token_lookup', cluster_name: label)
          nil
        end

        # The rotation maximum, always derived from Vault — no operator setting.
        #
        # Non-renewable token: it cannot outlive its initial TTL, so the
        # lease_duration from the auth response IS its max.
        #
        # Renewable token: its lifetime extends via renewals up to a cap. Infer the
        # cap from whatever Vault exposes — the explicit max TTL (lookup-self; set
        # via the issuing role's `token_explicit_max_ttl`), the issuing mount's
        # max_lease_ttl (sys/mounts), or the attached policies' max_ttl
        # (sys/policies/acl/:name) — taking the minimum. When nothing is capped,
        # the effective maximum is Vault's documented system default (32 days).
        # The rotation maximum is what Vault tells us about THIS token, and only
        # that: the explicit max from the lookup we already fetched, or the grant's
        # own duration. An UNcapped renewable token has no known maximum (nil) —
        # assuming a system default would treat an assumption as this token's
        # lifetime. The real ceiling is observed at runtime: a renewal that stops
        # extending the expiry, or the live expiry entering the rotation budget,
        # starts the handoff.
        def finalize_rotation_max(lookup)
          max = @renewable ? explicit_max_from(lookup) : @lease_duration
          max = max.to_f
          max = nil unless max.positive?

          # TEMP — rotation test hook. LEGION_CRYPT_TEST_TOKEN_MAX_TTL=<seconds>
          # overrides the derived maximum so a full rotation cycle is observable
          # (600 = 10m: successor mint inside the budget, deadline/promote at 10m,
          # and the successor runs the same 10m clock while the var stays set).
          # Remove after rotation testing.
          if (override = ::ENV['LEGION_CRYPT_TEST_TOKEN_MAX_TTL'].to_i).positive?
            max = override.to_f
            log.warn "TEMP rotation test hook active: token max TTL forced to #{max.to_i}s (LEGION_CRYPT_TEST_TOKEN_MAX_TTL)"
          end

          @state_mutex.synchronize do
            @token_max_ttl = max
            # Budget against the shorter of the startup maximum and this grant's
            # own duration: a renewable grant's live deadline is its current TTL
            # (renewals keep extending it), so a short-lived grant must not read
            # as "near expiry" against a long maximum and loop into replacement.
            # max is nil for a non-renewable zero-TTL grant (e.g. an adopted
            # static token): compact before comparing, and budget 0 when nothing
            # bounds the rotation.
            base = [max, @lease_duration].compact.min
            vault = Legion::Settings[:crypt][:vault]
            @rotation_budget = base ? [vault[:handoff_budget], (base * vault[:rotation_budget_ratio])].min : 0
          end
        end

        def explicit_max_from(lookup)
          value = lookup.is_a?(Hash) ? lookup[:explicit_max_ttl].to_i : 0
          value.positive? ? value : nil
        end

        def cluster_config
          @cluster_name ? Legion::Settings[:crypt][:vault][:clusters].fetch(@cluster_name) : Legion::Settings[:crypt][:vault]
        end

        def label
          @cluster_name || 'default'
        end

        def begin_lifecycle
          @state_mutex.synchronize do
            return false if @stop || @destroyed || @started

            @started = true
            true
          end
        end

        def start_maintenance
          @state_mutex.synchronize do
            return if @stop || @destroyed || @thread&.alive?

            @running = true
            @thread = Thread.new { maintenance_loop }
            @thread.name = "vault-session-#{label}"
          end
        end

        def crypt_stopping?
          Legion::Crypt.stopping
        end

        # Held by the caller or not: safe either way (single read of flags).
        def lifecycle_current?(generation: nil, **)
          !@stop && !@destroyed && !crypt_stopping? && (generation.nil? || generation == @generation)
        end

        def maintenance_loop
          while @state_mutex.synchronize { @running && lifecycle_current? }
            step = next_step
            step&.call
            break if @state_mutex.synchronize { @destroyed }

            interruptible_sleep(next_wake_delay)
          end
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_session.maintenance_loop', cluster_name: label)
          interruptible_sleep(Legion::Settings[:crypt][:vault][:renewal_check_interval])
          retry if @state_mutex.synchronize { @running && !@stop && !@destroyed }
        end

        # One action per iteration, in priority order.
        def next_step
          if @state_mutex.synchronize { @dethroned && !@decayed }
            return -> { destroy_everything!(deadline: monotonic_now + Legion::Settings[:crypt][:vault][:shutdown_timeout]) }
          end

          if @state_mutex.synchronize { @dethroned && @decayed }
            mark_expired_lease_state
            return -> { destroy_everything!(deadline: monotonic_now + Legion::Settings[:crypt][:vault][:shutdown_timeout]) } if terminal_state?

            return nil
          end

          return -> { renew_token } if renewal_due?

          lease_step = -> { maintain_leases }
          role_step = role_action
          return role_step if role_step

          lease_step
        end

        def role_action
          case role
          when :active
            if (handoff_due? || reauth_due?) && !@successor_requested && !@rotation_unavailable
              -> { request_successor }
            elsif deadline_reached? && !@promotion_requested
              -> { request_promotion }
            end
          when :candidate
            if all_switched?
              -> { request_commit }
            elsif own_deadline_reached?
              -> { own_deadline_action }
            else
              pending = next_pending_switch
              pending && -> { attempt_switch(name: pending) }
            end
          end
        end

        # --- token renewal (same token, same client) ---

        def renewal_due?
          @state_mutex.synchronize do
            return false unless @renewable && !@rejected && @expires_at

            monotonic_now >= @next_renew_attempt &&
              Time.now >= @expires_at - (@lease_duration * (1 - Legion::Settings[:crypt][:vault][:renewal_ratio]))
          end
        end

        def renew_token
          deadline, previous_token = @state_mutex.synchronize do
            remaining = @expires_at ? @expires_at - Time.now : 0
            [monotonic_now + [remaining, 0].max, @token]
          end
          renewed = Legion::Crypt::Vault::Operation.with_timeout(deadline: deadline) { renew_own_token }&.auth
          raise Legion::Crypt::Vault::Auth::AuthError, 'Vault token renewal returned no auth data' if renewed.nil?
          raise 'Vault token renewal returned a different token' unless renewed.client_token == previous_token

          @state_mutex.synchronize do
            previous_expires = @expires_at
            @grant = renewed
            @lease_duration = renewed.lease_duration.to_f
            @renewable = renewed.renewable?
            @expires_at = Time.now + @lease_duration if @lease_duration.positive?
            # Vault's documented behavior: renewals stop extending the expiry once
            # the token reaches its effective maximum. A grant that does not push
            # the deadline out is the signal to start the replacement handoff —
            # before the token expires, not after it dies.
            @renewal_capped = true if previous_expires && @expires_at &&
                                      (@expires_at - previous_expires) <= Legion::Settings[:crypt][:vault][:renewal_extension_epsilon]
            @rejected = false
            @renew_backoff = Legion::Settings[:crypt][:vault][:mint_backoff_initial]
            @next_renew_attempt = 0
          end
          Legion::Crypt::Vault.publish_grant_state(cluster_name: @cluster_name, session: self)
          log.info "Vault token renewed cluster=#{label} ttl=#{@state_mutex.synchronize { @lease_duration }}s"
        rescue Legion::Crypt::Vault::GrantRejectedError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_session.renew', cluster_name: label)
          mark_token_rejected
        rescue *FAILURES, Legion::Crypt::Vault::Auth::AuthError => e
          handle_exception(e, level: :error, operation: 'crypt.vault_session.renew', cluster_name: label)
          mark_token_rejected if e.is_a?(Legion::Crypt::Vault::HTTPClientError) && ![408, 429].include?(e.code)
          @state_mutex.synchronize do
            @next_renew_attempt = monotonic_now + @renew_backoff
            @renew_backoff = [@renew_backoff * 2, Legion::Settings[:crypt][:vault][:mint_backoff_max]].min
          end
        end

        def mark_token_rejected
          @state_mutex.synchronize { @rejected = true }
          Legion::Crypt::Vault.disconnect_grant_state(cluster_name: @cluster_name, session: self,
                                                      relogin_required: !reauthable?)
        end

        # Kerberos is the only auth method that can re-authenticate (ticket cache);
        # LDAP/JWT/static require an explicit login and never rotate.
        def reauthable?
          @auth_method == 'kerberos'
        end

        # --- successor (this session as A) ---

        # The replacement handoff starts BEFORE the token expires, when any of:
        # - the planned rotation point (startup-derived maximum) is reached,
        # - Vault stopped extending the expiry on renewal (effective maximum hit),
        # - the LIVE expiry is within the rotation budget (renewals are no longer
        #   holding the deadline out — the startup maximum may be days stale).
        def handoff_due?
          @state_mutex.synchronize do
            return false unless reauthable? && monotonic_now >= @next_mint_attempt

            planned = @token_max_ttl &&
                      monotonic_now >= (@issued_monotonic + @token_max_ttl - @rotation_budget)
            near_expiry = @expires_at && (@expires_at - Time.now) <= @rotation_budget
            planned || @renewal_capped || near_expiry
          end
        end

        # A reauthable (Kerberos) token that is ALREADY dead — terminal renewal
        # rejection or expired: renewal is off and the planned-rotation trigger is
        # days out. Mint the replacement now; the TGT is the only path back to a
        # live token. Non-reauthable grants (LDAP/JWT/static) never get a
        # successor — an explicit login is the only recovery, per plan.
        def reauth_due?
          @state_mutex.synchronize do
            dead = @rejected || (@expires_at && @expires_at <= Time.now)
            reauthable? && dead && monotonic_now >= @next_mint_attempt
          end
        end

        # The planned point (startup maximum) OR the live expiry: for a renewable
        # token the startup maximum can be days stale, so a dead-or-expired live
        # expiry promotes the waiting candidate now.
        def deadline_reached?
          @state_mutex.synchronize do
            planned = @token_max_ttl && monotonic_now >= (@issued_monotonic + @token_max_ttl)
            live = @expires_at && @expires_at <= Time.now
            planned || live
          end
        end

        def request_successor
          result = Legion::Crypt::Vault.request_successor(cluster_name: @cluster_name, requester: self)
          case result
          when true
            @state_mutex.synchronize do
              @successor_requested = true
              @mint_backoff = Legion::Settings[:crypt][:vault][:mint_backoff_initial]
              @next_mint_attempt = 0
            end
          when :config_error
            @rotation_unavailable = true
          else
            @state_mutex.synchronize do
              @next_mint_attempt = monotonic_now + @mint_backoff
              @mint_backoff = [@mint_backoff * 2, Legion::Settings[:crypt][:vault][:mint_backoff_max]].min
            end
          end
        end

        def request_promotion
          # Flag only on a committed promotion: a failed attempt retries on the
          # next tick instead of latching forever.
          return unless Legion::Crypt::Vault.request_promotion(cluster_name: @cluster_name)

          @promotion_requested = true
        end

        # --- handoff (this session as candidate B) ---

        def next_pending_switch
          @state_mutex.synchronize do
            @effective_defs.keys.map(&:to_sym).find do |name|
              state = @lease_states[name]
              next false if state == :switched
              next false if (at = @switch_next_attempt[name]) && at > monotonic_now

              # :restored leases are re-attempted with a fresh fetch; :pending and
              # :uncertain reuse the existing lease (reverify). Retry cadence is the
              # backoff above, not the loop interval.
              state.nil? || state == :restored || state == :uncertain
            end
          end
        end

        def attempt_switch(name:)
          outcome = advance_lease_switch(name: name)
          @state_mutex.synchronize do
            @lease_states[name] = outcome if outcome
            case outcome
            when :switched
              @switch_attempts[name] = 0
              @switch_next_attempt.delete(name)
            when :restored, :uncertain
              @switch_attempts[name] = (@switch_attempts[name] || 0) + 1
              @switch_next_attempt[name] = monotonic_now + [2**[@switch_attempts[name], 5].min, Legion::Settings[:crypt][:vault][:switch_retry_max]].min
            else
              @switch_next_attempt[name] = monotonic_now + Legion::Settings[:crypt][:vault][:renewal_check_interval]
            end
            @wake.broadcast
          end
        end

        def own_deadline_reached?
          @state_mutex.synchronize do
            planned = @token_max_ttl && monotonic_now >= (@issued_monotonic + @token_max_ttl)
            live = @expires_at && @expires_at <= Time.now
            planned || live
          end
        end

        # B's own hard deadline while still a candidate: promote if any consumer may be
        # on B (switched or uncertain); otherwise B is consumer-free and self-terminates.
        def own_deadline_action
          if consumer_dependent?
            request_commit(forced: true)
          else
            Legion::Crypt::Vault.drop_candidate(cluster_name: @cluster_name, session: self)
            destroy_everything!(deadline: monotonic_now + Legion::Settings[:crypt][:vault][:shutdown_timeout])
          end
        end

        def request_commit(forced: false)
          Legion::Crypt::Vault.request_commit(cluster_name: @cluster_name, candidate: self, forced: forced)
        end

        # --- shutdown helpers ---

        # Revokes every owned lease this session can still revoke. Returns
        # [revoked_count, still_tracked_count] — the remainder (terminal 403s and
        # deadline-stopped retries) is reported by the caller, never retried here.
        def shutdown_leases(deadline: nil)
          @state_mutex.synchronize { @owned_leases.each_value { |entry| entry[:retired] = true } }
          keys = @state_mutex.synchronize { @owned_leases.keys }
          revoked = 0
          keys.each do |key|
            break if deadline && monotonic_now >= deadline

            revoked += 1 if revoke_owned_lease(key: key, deadline: deadline) == :revoked
          end
          [revoked, @state_mutex.synchronize { @owned_leases.size }]
        end

        def revoke_token_now(deadline: nil)
          return false if @token.nil?

          Legion::Crypt::Vault::Operation.with_timeout(deadline: deadline) { revoke_own_token }
          true
        rescue *FAILURES => e
          handle_exception(e, level: :error, operation: 'crypt.vault_session.revoke_token', cluster_name: label,
                             outcome: 'incomplete')
          false
        end

        # --- wake scheduling ---

        def next_wake_delay
          @state_mutex.synchronize do
            delays = lease_maintenance_delays
            delays << renewal_delay_now
            delays << next_role_delay(role)
            interval = Legion::Settings[:crypt][:vault][:renewal_check_interval]
            (delays.min || interval).clamp(MINIMUM_WAIT, interval)
          end
        end

        def renewal_delay_now
          return Legion::Settings[:crypt][:vault][:renewal_check_interval] unless @renewable && !@rejected && @expires_at

          now_mono = monotonic_now
          remaining = @expires_at - Time.now
          delays = [remaining - (@lease_duration * (1 - Legion::Settings[:crypt][:vault][:renewal_ratio])), remaining]
          delays << (@next_renew_attempt - now_mono) if @next_renew_attempt.positive?
          delays.min
        end

        def next_role_delay(role)
          case role
          when :active
            now = monotonic_now
            delays = []
            if @token_max_ttl
              deadline = @issued_monotonic + @token_max_ttl
              delays << (deadline - (reauthable? ? @rotation_budget : 0) - now)
              delays << (@next_mint_attempt - now) if @next_mint_attempt.positive?
            end
            delays.empty? ? Legion::Settings[:crypt][:vault][:renewal_check_interval] : delays.min
          when :candidate
            now = monotonic_now
            delays = @switch_next_attempt.values.map { |at| at - now }
            delays << (@issued_monotonic + @token_max_ttl - now) if @token_max_ttl
            delays.empty? ? Legion::Settings[:crypt][:vault][:renewal_check_interval] : delays.min
          else
            Legion::Settings[:crypt][:vault][:renewal_check_interval]
          end
        end

        def interruptible_sleep(seconds = nil)
          # Delay computed before taking the mutex: next_wake_delay synchronizes on
          # the same (non-reentrant) mutex.
          seconds ||= next_wake_delay
          @state_mutex.synchronize do
            @wake.wait(@state_mutex, seconds) if @running && !@stop && !@destroyed
          end
        end

        # Dethroned decay terminal: token dead and nothing left to serve or revoke.
        def terminal_state?
          @state_mutex.synchronize do
            @dethroned && token_dead_state? &&
              @active_leases.values.all? { |lease| !lease_unexpired?(lease: lease) } &&
              @owned_leases.values.all? { |entry| entry[:terminal] || @owned_leases.empty? }
          end
        end

        def monotonic_now
          ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
        end
      end
    end
  end
end
