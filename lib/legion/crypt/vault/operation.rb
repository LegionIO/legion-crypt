# frozen_string_literal: true

require 'timeout'
require 'legion/crypt/settings'

module Legion
  module Crypt
    module Vault
      module Operation
        extend Legion::Logging::Helper

        # The shutdown deadline is registered under crypt.vault.shutdown_timeout.

        def self.with_timeout(deadline: nil, **)
          timeout = Legion::Settings[:crypt][:vault][:operation_timeout]
          raise ArgumentError, 'Vault operation_timeout must be a finite positive number' unless timeout.is_a?(Numeric) && timeout.finite? && timeout.positive?

          if deadline
            remaining = deadline - ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
            raise Timeout::Error, 'Vault operation deadline expired' unless remaining.positive?

            timeout = [timeout, remaining].min
          end
          operation_deadline = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC) + timeout
          Timeout.timeout(timeout) { yield(operation_deadline) }
        end
      end
    end
  end
end
