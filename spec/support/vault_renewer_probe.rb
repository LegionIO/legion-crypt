# frozen_string_literal: true

# Isolated probe for the legacy Vault::Renewer actor. It boots a real Vault session
# (static-token adopt) against a local TCP fixture that answers the boot wire calls
# (sys/health, auth/token/lookup-self), then exercises the actor's real timer
# lifecycle. Session loops own all renewal, so the actor's tick — which dispatches
# the Legion::Crypt.renew_sessions seam — must never reach the wire; the probe
# counts every request the fixture receives after boot.

require 'socket'
require 'timeout'
require 'legion/logging'
require 'legion/logging/helper'
Legion::Logging.setup(level: :fatal)
require 'legion/crypt'
require 'legion/extensions/helpers/lex'
require 'legion/crypt/vault/renewer'

scenario = ARGV.fetch(0)
raise ArgumentError, 'Unknown renewal scenario' unless %w[renew cancel].include?(scenario)

server_logger = Object.new.extend(Legion::Logging::Helper)
listener = worker = actor = timer = nil

# Records dispatches to the renewal seam (the actor's runner_function) without
# touching the real implementation; the actor, timer, and dispatch stay real.
seam_calls = []
seam_recorder = Module.new do
  define_method(:renew_sessions) do |**|
    seam_calls << Process.clock_gettime(Process::CLOCK_MONOTONIC)
    super
  end
end
Legion::Crypt.singleton_class.prepend(seam_recorder)
requests = []
requests_mutex = Mutex.new

begin
  Timeout.timeout(25) do
    configuration = Legion::Crypt::Settings.default
    configuration[:vault].merge!(token: 'probe-token', clusters: {}, vault_namespace: nil)
    listener = TCPServer.new('127.0.0.1', 0)
    configuration[:vault].merge!(address: '127.0.0.1', port: listener.addr[1])
    worker = Thread.new do
      while (socket = listener.accept)
        begin
          request_line = socket.gets
          break if request_line.nil?

          method, path = request_line.split
          headers = {}
          while (line = socket.gets) && line != "\r\n"
            name, value = line.split(':', 2)
            headers[name.downcase] = value.strip
          end
          requests_mutex.synchronize { requests << { method: method, path: path } }
          body =
            case path
            when '/v1/sys/health'
              Legion::JSON.dump({ initialized: true, sealed: false, standalone: true })
            when '/v1/auth/token/lookup-self'
              Legion::JSON.dump({ ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' })
            else
              Legion::JSON.dump({ data: {} })
            end
          socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\n" \
                       "Connection: close\r\n\r\n#{body}")
        ensure
          socket.close
        end
      end
    rescue StandardError => e
      # Listener closed (probe teardown) — the accept loop's only expected failure.
      server_logger.handle_exception(e, level: :warn, operation: 'vault_renewer_probe.server')
    end
    Legion::Settings.set_prop(:crypt, configuration)
    Legion::Crypt::Vault.start
    boot_requests = requests_mutex.synchronize { requests.dup }

    actor = Legion::Crypt::Vault::Renewer.new
    timer = actor.instance_variable_get(:@timer)

    if scenario == 'renew'
      # Wait for the first tick (5s interval) to dispatch the renewal seam.
      deadline = Time.now + 9
      sleep 0.1 while seam_calls.empty? && Time.now < deadline
    end

    actor.cancel
    terminated = timer.wait_for_termination(1)

    result = {
      requests:   requests_mutex.synchronize { requests - boot_requests },
      sessions:   Legion::Crypt::Vault.live_session_count,
      ticked:     seam_calls.any?,
      terminated: terminated,
      running:    timer.running?
    }
    puts "RENEWER_RESULT=#{Legion::JSON.dump(result)}"
  end
ensure
  actor&.cancel
  timer&.wait_for_termination(1)
  listener&.close
  worker&.kill
  worker&.join
  Legion::Crypt::Vault.shutdown
end
