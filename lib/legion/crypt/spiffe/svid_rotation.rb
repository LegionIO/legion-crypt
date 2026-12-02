# frozen_string_literal: true

require 'legion/logging/helper'

module Legion
  module Crypt
    module Spiffe
      # Background thread that keeps the current X.509 SVID fresh.
      #
      # Mirrors the pattern used by CertRotation (mTLS) but targets the
      # SPIFFE Workload API instead of Vault PKI.  The check interval
      # defaults to 60 seconds; renewal fires when the SVID is past 50%
      # of its lifetime (configurable via security.spiffe.renewal_window).
      class SvidRotation
        include Legion::Logging::Helper

        attr_reader :check_interval, :current_svid

        def initialize(check_interval: nil, client: nil)
          @check_interval = check_interval || Legion::Settings[:crypt][:spiffe][:rotation_check_interval]
          @client         = client || Legion::Crypt::Spiffe::WorkloadApiClient.new
          @current_svid   = nil
          @issued_at      = nil
          @running        = false
          @thread         = nil
          @mutex          = Mutex.new
        end

        def start
          return unless Legion::Crypt::Spiffe.enabled?
          return if running?

          @running = true
          @thread  = Thread.new { rotation_loop }
          @thread.name = 'spiffe-svid-rotation'
          log.info '[SPIFFE] SvidRotation started'
        end

        def stop
          @running = false
          begin
            @thread&.wakeup
          rescue ThreadError => e
            handle_exception(e, level: :warn, operation: 'crypt.spiffe.svid_rotation.stop')
            nil
          end
          @thread&.join(Legion::Settings[:crypt][:spiffe][:shutdown_join])
          if @thread&.alive?
            log.warn '[SPIFFE] SvidRotation thread did not stop within timeout'
          else
            @thread = nil
          end
          log.info '[SPIFFE] SvidRotation stopped'
        end

        def running?
          (@running && @thread&.alive?) || false
        end

        def rotate!
          svid = @client.fetch_x509_svid
          @mutex.synchronize do
            @current_svid = svid
            @issued_at    = Time.now
          end
          log.info("[SPIFFE] SVID rotated: id=#{svid.spiffe_id} expiry=#{svid.expiry}")
          svid
        end

        def needs_renewal?
          svid      = nil
          issued_at = nil
          @mutex.synchronize do
            svid      = @current_svid
            issued_at = @issued_at
          end

          return true if svid.nil? || issued_at.nil?
          return true if svid.expired?

          total = svid.expiry - issued_at
          return true if total <= 0

          remaining = svid.expiry - Time.now
          fraction  = remaining / total
          fraction < renewal_window
        end

        private

        def rotation_loop
          begin
            rotate!
          rescue StandardError => e
            handle_exception(e, level: :error, operation: 'crypt.spiffe.svid_rotation.rotation_loop')
            log.error("[SPIFFE] Initial SVID fetch failed: #{e.message}")
          end
          loop_check
        end

        def loop_check
          while @running
            interruptible_sleep(@check_interval)
            next unless @running && needs_renewal?

            begin
              log.info('[SPIFFE] SVID renewal window reached, rotating current SVID')
              rotate!
            rescue StandardError => e
              handle_exception(e, level: :error, operation: 'crypt.spiffe.svid_rotation.loop_check')
              log.error("[SPIFFE] SVID rotation failed: #{e.message}")
            end
          end
        rescue StandardError => e
          handle_exception(e, level: :error, operation: 'crypt.spiffe.svid_rotation.loop_check')
          log.error("[SPIFFE] SvidRotation loop error: #{e.message}")
          retry if @running
        end

        def interruptible_sleep(seconds)
          deadline = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) + seconds
          while @running && (remaining = deadline - ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)).positive?
            sleep([remaining, Legion::Settings[:crypt][:spiffe][:poll_slice]].min)
          end
        end

        def renewal_window
          window = Legion::Settings.dig(:security, :spiffe, :renewal_window)
          window = Legion::Settings[:crypt][:spiffe][:svid_renewal_ratio] if window.nil?
          unless window.is_a?(Numeric) && window.finite? && window >= 0 && window < 1
            raise ArgumentError, 'SVID renewal window must be finite and between zero and one (exclusive)'
          end

          window
        end
      end
    end
  end
end
