# frozen_string_literal: true

require 'spec_helper'

require 'legion/crypt/vault'

RSpec.describe Legion::Crypt::Vault do
  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:requests) { [] }
  let(:lookup_body) { { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' } }

  before do
    allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
      connection = original.call(**options) do |builder|
        configure.call(builder)
        builder.adapter :test, stubs
      end
      allow(connection).to receive(:run_request).and_wrap_original do |original_method, method, path, *rest|
        requests << { method: method.to_s.upcase, path: path }
        original_method.call(method, path, *rest)
      end
      connection
    end
  end

  after do
    # Destroy any session this example left in the process-global registry, then
    # reset the one-shot shutdown latch for the next example.
    Legion::Crypt::Vault.slots.each_value do |record|
      record.values_at(:active, :candidate, :retiring).compact.each do |session|
        session.destroy_everything!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2)
      end
    end
    Legion::Crypt::Vault.slots.clear
    Legion::Crypt::Vault.instance_variable_set(:@shutdown_started, false)
  end

  def json_response(data: {}, status: 200, **)
    [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
  end

  def stub_boot_wire
    stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
    stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
  end

  def configure_cluster(name, address:, token:)
    Legion::Settings[:crypt][:vault][:clusters][name] = { protocol: 'http', address: address, port: 8200, token: token }
  end

  describe '#connect_vault' do
    it 'reflects the published connected flag without dialing Vault' do
      expect(described_class.connect_vault).to be(false)

      Legion::Settings[:crypt][:vault][:connected] = true

      expect(described_class.connect_vault).to be(true)
    end
  end

  describe '#start' do
    it 'boots a static-token cluster and installs its session' do
      stub_boot_wire
      configure_cluster(:primary, address: 'http://vault-primary.example:8200', token: 'fixture-token')
      Legion::Settings[:crypt][:vault][:default] = :primary

      expect(described_class.start).to be(true)

      session = described_class.active_session(cluster_name: :primary)
      expect(session.token).to eq('fixture-token')
      expect(session.minted?).to be(false)
      cluster = Legion::Settings[:crypt][:vault][:clusters][:primary]
      expect(cluster[:connected]).to be(true)
      expect(cluster[:token]).to eq('fixture-token')
    end

    it 'skips an unhealthy cluster without failing the boot' do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: false, sealed: true }) }
      configure_cluster(:primary, address: 'http://vault-primary.example:8200', token: 'fixture-token')

      expect(described_class.start).to be(true)
      expect(described_class.active_session(cluster_name: :primary)).to be_nil
      expect(Legion::Settings[:crypt][:vault][:clusters][:primary][:connected]).to be(false)
    end

    it 'returns false while Crypt is stopping' do
      stub_boot_wire
      configure_cluster(:primary, address: 'http://vault-primary.example:8200', token: 'fixture-token')
      allow(Legion::Crypt).to receive(:stopping).and_return(true)

      expect(described_class.start).to be(false)
      expect(described_class.live_session_count).to be(0)
    end

    it 'returns false when Vault is disabled' do
      Legion::Settings[:crypt][:vault][:enabled] = false

      expect(described_class.start).to be(false)
    end
  end

  describe '#shutdown' do
    let(:lease_body) do
      { data: { username: 'pg-user', password: 'pg-secret' },
        lease_id: 'postgresql/creds/node/lease-1', lease_duration: 3600, renewable: true }
    end

    def boot_two_clusters
      stub_boot_wire
      stubs.get('/v1/postgresql/creds/node') { json_response(data: lease_body) }
      Legion::Settings[:crypt][:vault][:default] = :primary
      Legion::Settings[:crypt][:vault][:leases] = { postgresql: { path: 'postgresql/creds/node' } }
      configure_cluster(:primary, address: 'http://vault-primary.example:8200', token: 'primary-token')
      configure_cluster(:secondary, address: 'http://vault-secondary.example:8200', token: 'secondary-token')
      described_class.start
    end

    it 'revokes owned leases across sessions and does not retry a terminal 403' do
      boot_two_clusters
      primary = described_class.active_session(cluster_name: :primary)
      log_double = double('logger', info: nil, warn: nil, error: nil, debug: nil)
      allow(primary).to receive(:log).and_return(log_double)
      stubs.put('/v1/sys/leases/revoke') { json_response(data: { errors: ['permission denied'] }, status: 403) }

      expect(described_class.shutdown).to be(true)

      # Terminal revocation: exactly one attempt, no retry.
      expect(requests.count { |entry| entry[:path] == '/v1/sys/leases/revoke' }).to eq(1)
      expect(described_class.live_session_count).to be(0)
      expect(log_double).to have_received(:error).with(/incomplete cleanup/)
    end

    it 'stops all cleanup at the shared deadline rather than granting each session a fresh budget' do
      boot_two_clusters
      Legion::Settings[:crypt][:vault][:operation_timeout] = 1
      stubs.put('/v1/sys/leases/revoke') do
        sleep 5
        json_response
      end
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      # The first session's bounded revocation consumes the whole deadline, so the
      # loop must stop before reaching the second session.
      expect(described_class.shutdown(deadline: started + 0.45)).to be(false)

      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
      expect(requests.count { |entry| entry[:path] == '/v1/sys/leases/revoke' }).to eq(1)
      expect(described_class.active_session(cluster_name: :secondary)).not_to be_nil
    end

    it 'applies the whole-close deadline even when the caller supplies none' do
      stub_const('Legion::Crypt::Vault::Operation::SHUTDOWN_TIMEOUT', 0.45)
      boot_two_clusters
      Legion::Settings[:crypt][:vault][:operation_timeout] = 1
      stubs.put('/v1/sys/leases/revoke') do
        sleep 5
        json_response
      end
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      expect(described_class.shutdown).to be(false)

      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 1
      expect(described_class.active_session(cluster_name: :secondary)).not_to be_nil
    end

    it 'is idempotent: a second pass reports clean without re-destroying' do
      boot_two_clusters
      stubs.put('/v1/sys/leases/revoke') { json_response }

      expect(described_class.shutdown).to be(true)
      requests_after_first = requests.size

      expect(described_class.shutdown).to be(true)
      expect(requests.size).to eq(requests_after_first)
    end
  end

  # KV/logical routing: requests dispatch through the ACTIVE session for the
  # selected cluster (the session is the Vault HTTP endpoint).
  describe 'client routing' do
    before do
      stub_boot_wire
      Legion::Settings[:crypt][:vault][:default] = :primary
      configure_cluster(:primary, address: 'http://vault-primary.example:8200', token: 'primary-token')
      configure_cluster(:secondary, address: 'http://vault-secondary.example:8200', token: 'secondary-token')
      described_class.start
    end

    def kv_v2_body(data)
      json_response(data: { data: { data: data, metadata: { version: 1 } } })
    end

    describe '#get' do
      it 'reads through the default cluster session' do
        stubs.get('/v1/legion/data/mypath') do |env|
          expect(env.request_headers['X-Vault-Token']).to eq('primary-token')
          kv_v2_body({ value: 'secret_val' })
        end

        expect(described_class.get('mypath')).to eq(value: 'secret_val')
      end

      it 'returns nil when the path does not exist' do
        stubs.get('/v1/legion/data/missing') { json_response(status: 404) }

        expect(described_class.get('missing')).to be_nil
      end

      it 'routes an explicit cluster selection through that cluster session' do
        stubs.get('/v1/legion/data/mypath') do |env|
          expect(env.request_headers['X-Vault-Token']).to eq('secondary-token')
          kv_v2_body({ value: 'secondary' })
        end

        expect(described_class.get('mypath', cluster_name: :secondary)).to eq(value: 'secondary')
      end

      it 'raises when the requested cluster has no session' do
        expect { described_class.get('mypath', cluster_name: :missing) }
          .to raise_error(ArgumentError, /not connected/)
      end
    end

    describe '#write' do
      it 'writes through the cluster kv client' do
        stubs.put('/v1/legion/data/mypath') do |env|
          expect(Legion::JSON.load(env.body)).to eq(data: { key: 'val' })
          json_response
        end

        described_class.write('mypath', key: 'val')
      end
    end

    describe '#exist?' do
      it 'is true when metadata exists' do
        stubs.get('/v1/legion/metadata/mypath') { json_response(data: { version: 1 }) }

        expect(described_class.exist?('mypath')).to be(true)
      end

      it 'is false when metadata is missing' do
        stubs.get('/v1/legion/metadata/gone') { json_response(status: 404) }

        expect(described_class.exist?('gone')).to be(false)
      end
    end

    describe '#delete' do
      it 'deletes through the cluster logical client' do
        stubs.delete('/v1/secret/mypath') { json_response }

        expect(described_class.delete('secret/mypath')).to eq(success: true, path: 'secret/mypath')
      end

      it 'returns success: false on error' do
        stubs.delete('/v1/secret/mypath') { json_response(data: { errors: ['permission denied'] }, status: 403) }

        result = described_class.delete('secret/mypath')
        expect(result[:success]).to be(false)
        expect(result[:error]).to match(/permission denied/)
      end
    end

    describe '#read (logical)' do
      it 'reads through the cluster logical client and preserves lease metadata' do
        stubs.get('/v1/database/creds/myrole') do
          json_response(data: { data: { token: 'abc' }, lease_id: 'database/creds/myrole/lease-1',
                                lease_duration: 3600, renewable: true })
        end

        expect(described_class.read('database/creds/myrole')).to eq(token: 'abc')
      end
    end
  end

  context 'legacy single-cluster configuration' do
    before do
      stub_boot_wire
      Legion::Settings[:crypt][:vault][:token] = 'legacy-token'
      described_class.start
    end

    it 'routes KV reads through the default session installed in the nil slot' do
      stubs.get('/v1/legion/data/mypath') do |env|
        expect(env.request_headers['X-Vault-Token']).to eq('legacy-token')
        json_response(data: { data: { data: { value: 'legacy' }, metadata: { version: 1 } } })
      end

      expect(described_class.get('mypath')).to eq(value: 'legacy')
    end
  end

  describe 'token death recovery' do
    def recovery_grant(token)
      Legion::Crypt::Vault::Client::Auth.new(data: { client_token: token, lease_duration: 3600, renewable: true,
                                                     metadata: { username: 'recovery@example.com' } })
    end

    let(:strategy) do
      dbl = double('auth strategy')
      allow(dbl).to receive(:authenticate)
        .and_return(recovery_grant('recovery-old-token'), recovery_grant('recovery-new-token'))
      dbl
    end

    before do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      stubs.put('/v1/auth/token/revoke-self') { json_response }
      Legion::Settings[:crypt][:vault][:default] = :primary
      Legion::Settings[:crypt][:vault][:clusters][:primary] = {
        protocol: 'http', address: 'http://vault-primary.example:8200', port: 8200, token: nil, auth_method: 'kerberos'
      }
      allow(Legion::Crypt::Vault::Auth::Kerberos).to receive(:new).and_return(strategy)
    end

    it 'boots the kerberos session in the active role and mints a candidate successor when its token dies' do
      described_class.start
      active = described_class.active_session(cluster_name: :primary)
      expect(active.token).to eq('recovery-old-token')
      # Boot installs into the active slot: the session's role is :active, where
      # rotation and token-dead recovery live.
      expect(active.send(:role)).to eq(:active)

      active.send(:mark_token_rejected)

      active.send(:next_step).call

      candidate = described_class.candidate_session(cluster_name: :primary)
      expect(candidate).not_to be_nil
      expect(candidate.token).to eq('recovery-new-token')
    end
  end

  describe 'handoff consumer gating and promotion' do
    def gate_grant(token)
      Legion::Crypt::Vault::Client::Auth.new(data: { client_token: token, lease_duration: 3600, renewable: true,
                                                     metadata: { username: 'gate@example.com' } })
    end

    let(:strategy) do
      dbl = double('auth strategy')
      allow(dbl).to receive(:authenticate)
        .and_return(gate_grant('gate-old-token'), gate_grant('gate-new-token'))
      dbl
    end

    before do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      stubs.put('/v1/auth/token/revoke-self') { json_response }
      Legion::Settings[:crypt][:vault][:default] = :primary
      Legion::Settings[:crypt][:vault][:clusters][:primary] = {
        protocol: 'http', address: 'http://vault-primary.example:8200', port: 8200, token: nil, auth_method: 'kerberos'
      }
      allow(Legion::Crypt::Vault::Auth::Kerberos).to receive(:new).and_return(strategy)
    end

    def boot_with_candidate
      described_class.start
      active = described_class.active_session(cluster_name: :primary)
      active.send(:mark_token_rejected)
      active.send(:next_step).call
      [active, described_class.candidate_session(cluster_name: :primary)]
    end

    it 'entitles the candidate, not the superseded active, to drive the consumer during a handoff' do
      active, candidate = boot_with_candidate

      expect(described_class.publish_entitled?(cluster_name: :primary, session: candidate)).to be(true)
      expect(described_class.publish_entitled?(cluster_name: :primary, session: active)).to be(false)
      # A session outside the registry (standalone) has no handoff state to lose.
      expect(described_class.publish_entitled?(cluster_name: :absent, session: active)).to be(true)
    end

    it 'promotes the waiting candidate at the deadline without crashing the forced commit' do
      _active, candidate = boot_with_candidate

      described_class.request_promotion(cluster_name: :primary)

      expect(described_class.active_session(cluster_name: :primary)).to equal(candidate)
    end

    it 'reissues leases deferred during the handoff once the candidate commits' do
      _active, candidate = boot_with_candidate

      described_class.send(:defer_reissue, :postgresql)
      expect(candidate).to receive(:reissue_lease).with(:postgresql)

      described_class.request_promotion(cluster_name: :primary)
    end
  end
end

RSpec.describe Legion::Crypt, 'configured KV mounts' do
  around do |example|
    original = Legion::Settings[:crypt]
    Legion::Settings.set_prop(:crypt, Legion::Crypt::Settings.default)
    example.run
  ensure
    Legion::Settings.set_prop(:crypt, original)
  end

  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:lookup_body) { { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' } }

  before do
    allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
      original.call(**options) do |builder|
        configure.call(builder)
        builder.adapter :test, stubs
      end
    end
    stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
    stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
  end

  after do
    Legion::Crypt::Vault.slots.each_value do |record|
      record.values_at(:active, :candidate, :retiring).compact.each do |session|
        session.destroy_everything!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2)
      end
    end
    Legion::Crypt::Vault.slots.clear
  end

  def json_response(data: {}, status: 200, **)
    [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
  end

  [false, true].each do |clustered|
    it "round trips secrets on the configured mount with clustered=#{clustered}" do
      Legion::Settings[:crypt][:vault].merge!(
        kv_path: 'private', token: 'fixture-token',
        default: clustered ? :primary : nil,
        clusters: if clustered
                    { primary: { protocol: 'http', address: 'http://vault-primary.example:8200',
                                                             port: 8200, token: 'fixture-token' } }
                  else
                    {}
                  end
      )
      stored = nil
      written = []
      stubs.put('/v1/private/data/worker') do |env|
        written << Legion::JSON.load(env.body)
        stored = written.last[:data]
        json_response
      end
      stubs.get('/v1/private/data/worker') do
        stored ? json_response(data: { data: { data: stored, metadata: { version: 1 } } }) : json_response(status: 404)
      end
      stubs.get('/v1/private/metadata/worker') do
        stored ? json_response(data: { version: 1 }) : json_response(status: 404)
      end

      Legion::Crypt::Vault.start

      expect(described_class.exist?('worker')).to be(false)
      described_class.write('worker', password: 'fixture-secret')
      expect(described_class.get('worker')).to eq(password: 'fixture-secret')
      expect(described_class.exist?('worker')).to be(true)
      expect(written).to eq([{ data: { password: 'fixture-secret' } }])
    end
  end
end
