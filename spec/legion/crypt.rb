# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'

require 'legion/crypt'
require 'legion/transport/settings'

RSpec.describe Legion::Crypt do
  # Registry cleanup: destroy any live session and reset the one-shot Vault
  # shutdown latch so each example starts from a clean Vault lifecycle.
  after do
    Legion::Crypt::Vault.slots.each_value do |record|
      record.values_at(:active, :candidate, :retiring).compact.each do |session|
        session.destroy_everything!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2)
      end
    end
    Legion::Crypt::Vault.slots.clear
    Legion::Crypt::Vault.instance_variable_set(:@shutdown_started, false)
  end

  describe 'private key persistence' do
    let(:configuration) do
      Legion::Crypt::Settings.default.merge(save_private_key: true, vault: Legion::Crypt::Settings.vault.merge(token: nil))
    end
    let(:private_key) { OpenSSL::PKey::RSA.new(2048) }

    around do |example|
      Dir.mktmpdir('crypt-key') do |directory|
        Dir.chdir(directory) { example.run }
      end
    end

    before do
      described_class.shutdown
      Legion::Settings.set_prop(:crypt, configuration)
      @original_private_key = described_class.instance_variable_get(:@private_key)
      described_class.instance_variable_set(:@private_key, nil)
    end

    after do
      described_class.shutdown
      described_class.instance_variable_set(:@private_key, @original_private_key)
    end

    it 'creates owner-only key files even with a permissive umask' do
      original_umask = File.umask(0)
      described_class.start
      expect(File.stat('legionio.key').mode & 0o777).to eq(0o600)
    ensure
      File.umask(original_umask)
    end

    it 'repairs a pre-existing permissive key file before saving' do
      File.write('legionio.key', private_key.to_pem)
      File.chmod(0o644, 'legionio.key')
      described_class.start
      expect(File.stat('legionio.key').mode & 0o777).to eq(0o600)
    end

    it 'does not create a key file when saving is disabled' do
      configuration[:save_private_key] = false
      described_class.start
      expect(File.exist?('legionio.key')).to be(false)
    end
  end

  describe '.vault_connected?' do
    let(:configuration) { Legion::Crypt::Settings.default }

    before { Legion::Settings.set_prop(:crypt, configuration) }

    it 'returns true when the top-level vault flag is set' do
      configuration[:vault][:connected] = true

      expect(Legion::Crypt.vault_connected?).to be(true)
    end

    it 'returns true when any clustered Vault client is connected' do
      configuration[:vault][:connected] = false
      configuration[:vault][:clusters][:primary] = { connected: true, token: 'abc' }

      expect(Legion::Crypt.vault_connected?).to be(true)
    end

    it 'returns false when neither the top-level flag nor clusters are connected' do
      configuration[:vault][:connected] = false

      expect(Legion::Crypt.vault_connected?).to be(false)
    end

    it 'propagates invalid settings structure instead of reporting a disconnected Vault' do
      configuration[:vault][:clusters] = nil

      expect { described_class.vault_connected? }.to raise_error(NoMethodError)
    end
  end

  describe '.delete' do
    before { Legion::Settings.set_prop(:crypt, Legion::Crypt::Settings.default) }

    context 'when Vault is available' do
      let(:stubs) { Faraday::Adapter::Test::Stubs.new }

      def kv_response(data: {}, status: 200)
        [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
      end

      before do
        allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
          original.call(**options) do |builder|
            configure.call(builder)
            builder.adapter :test, stubs
          end
        end
        stubs.get('/v1/sys/health') { kv_response(data: { initialized: true, sealed: false }) }
        stubs.get('/v1/auth/token/lookup-self') do
          kv_response(data: { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' })
        end
        Legion::Settings[:crypt][:vault][:token] = 'fixture-token'
        Legion::Crypt::Vault.start
      end

      it 'removes a previously readable Vault secret' do
        path = 'secret/data/legion/workers/w-1/entra'
        store = { path => { token: 'secret' } }
        stubs.get("/v1/#{path}") do
          store.key?(path) ? kv_response(data: { data: store[path] }) : kv_response(status: 404)
        end
        stubs.delete("/v1/#{path}") do
          store.delete(path)
          kv_response
        end

        expect(described_class.read(path)).to eq(token: 'secret')
        expect(described_class.delete(path)).to include(success: true)
        expect(described_class.read(path)).to be_nil
      end
    end

    context 'when Vault is not available' do
      before do
        allow(described_class).to receive(:vault_client).and_raise(StandardError, 'not connected')
      end

      it 'returns failure without raising' do
        result = Legion::Crypt.delete('secret/data/legion/workers/w-1/entra')
        expect(result[:success]).to be false
      end
    end
  end

  describe 'startup failure handling' do
    before do
      described_class.shutdown
      Legion::Settings[:crypt][:save_private_key] = false
      Legion::Settings[:crypt][:vault][:token] = nil
    end

    after { described_class.shutdown }

    it 'propagates invalid lease configuration instead of completing startup' do
      Legion::Settings[:crypt][:vault][:leases] = nil

      expect { described_class.start(mode: :infra) }.to raise_error(NoMethodError)
    end

    it 'propagates SPIFFE startup programming errors instead of completing startup' do
      Legion::Settings.set_prop(:security, { spiffe: { enabled: true } })
      failure = ArgumentError.new('invalid rotation constructor arguments')
      allow(Legion::Crypt::Spiffe::SvidRotation).to receive(:new).and_raise(failure)

      expect { described_class.start }.to(raise_error { |error| expect(error).to equal(failure) })
    end
  end

  describe 'failure-isolated shutdown' do
    let(:configuration) do
      Legion::Crypt::Settings.default.merge(save_private_key: false, vault: Legion::Crypt::Settings.vault.merge(token: nil))
    end
    let(:stubs) { Faraday::Adapter::Test::Stubs.new }

    def kv_response(data: {}, status: 200)
      [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
    end

    def stub_boot_wire
      stubs.get('/v1/sys/health') { kv_response(data: { initialized: true, sealed: false }) }
      stubs.get('/v1/auth/token/lookup-self') do
        kv_response(data: { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' })
      end
    end

    before do
      described_class.shutdown
      Legion::Settings.set_prop(:crypt, configuration)
      allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
        original.call(**options) do |builder|
          configure.call(builder)
          builder.adapter :test, stubs
        end
      end
      stub_boot_wire
    end

    after { described_class.shutdown }

    it 'completes cleanup and permits restart after a session revocation fails' do
      configuration[:vault][:default] = :primary
      configuration[:vault][:leases] = { postgresql: { path: 'postgresql/creds/node' } }
      configuration[:vault][:clusters][:primary] = {
        protocol: 'http', address: 'http://vault-primary.example:8200', port: 8200, token: 'primary-token'
      }
      stubs.get('/v1/postgresql/creds/node') do
        kv_response(data: { data: { username: 'pg', password: 'pg-pass' },
                            lease_id: 'postgresql/creds/node/lease-1', lease_duration: 3600, renewable: true })
      end
      stubs.put('/v1/sys/leases/revoke') { kv_response(data: { errors: ['permission denied'] }, status: 403) }

      Legion::Crypt::Vault.start
      described_class.shutdown

      # A terminal revocation is reported, and the session is destroyed and
      # deregistered regardless...
      expect(Legion::Crypt::Vault.live_session_count).to be(0)

      # ...and a fresh lifecycle boots on the clean registry.
      Legion::Crypt::Vault.start
      expect(Legion::Crypt::Vault.active_session(cluster_name: :primary)).not_to be_nil
    end

    it 'reports a minted token that was not revoked while still destroying the session' do
      configuration[:vault][:default] = :primary
      configuration[:vault][:clusters][:primary] = {
        protocol: 'http', address: 'http://vault-primary.example:8200', port: 8200, token: nil, auth_method: 'ldap',
        ldap: { auth_path: 'auth/ldap/login' }
      }
      stubs.put('/v1/auth/ldap/login/fixture-user') do
        kv_response(data: { auth: { client_token: 'minted-token', lease_duration: 3600, renewable: true,
                                    metadata: { username: 'fixture-user@example.com' } } })
      end
      stubs.put('/v1/auth/token/revoke-self') { kv_response(data: { errors: ['permission denied'] }, status: 403) }

      grant = described_class.ldap_login(cluster_name: :primary, username: 'fixture-user', password: 'fixture-pass')
      session = Legion::Crypt::Vault.active_session(cluster_name: :primary)
      log_double = double('logger', info: nil, warn: nil, error: nil, debug: nil)
      allow(session).to receive(:log).and_return(log_double)

      described_class.shutdown

      expect(grant[:token]).to eq('minted-token')
      expect(Legion::Crypt::Vault.live_session_count).to be(0)
      expect(log_double).to have_received(:error).with(/incomplete cleanup/)
    end

    it 'retires the cluster session on shutdown and rebuilds it from new configuration' do
      configuration[:vault][:default] = :primary
      configuration[:vault][:clusters][:primary] = {
        protocol: 'https', address: 'first.example.com', port: 8200, token: 'primary-token'
      }

      Legion::Crypt::Vault.start
      previous = described_class.vault_client(:primary)
      expect(previous).to be_a(Legion::Crypt::Vault::Session)

      described_class.shutdown

      # The session IS the client: shutdown destroys it, and a new lifecycle
      # builds a fresh one from the (changed) configuration.
      expect(described_class.vault_client(:primary)).to be_nil
      configuration[:vault][:clusters][:primary][:address] = 'second.example.com'
      Legion::Crypt::Vault.start
      replacement = described_class.vault_client(:primary)
      expect(replacement).not_to equal(previous)
      expect(replacement.address).to eq('https://second.example.com:8200')
    end
  end
end

RSpec.describe 'Legion::Crypt JWT convenience methods' do
  around do |example|
    original = Legion::Settings[:crypt]
    Legion::Settings.set_prop(:crypt, Legion::Crypt::Settings.default.merge(cluster_secret: SecureRandom.hex(32)))
    example.run
  ensure
    Legion::Settings.set_prop(:crypt, original)
  end

  describe '.issue_token' do
    it 'issues an HS256 token using cluster secret' do
      token = Legion::Crypt.issue_token({ node_id: 'test' })
      expect(token).to be_a(String)
      expect(token.split('.').length).to eq(3)
    end

    it 'issues an RS256 token using private key' do
      token = Legion::Crypt.issue_token({ node_id: 'test' }, algorithm: 'RS256')
      expect(token).to be_a(String)

      decoded = Legion::Crypt::JWT.decode(token)
      expect(decoded[:node_id]).to eq('test')
    end

    it 'uses default ttl from settings' do
      token = Legion::Crypt.issue_token({ node_id: 'test' })
      decoded = Legion::Crypt::JWT.decode(token)
      expect(decoded[:exp] - decoded[:iat]).to eq(3600)
    end

    it 'allows overriding ttl' do
      token = Legion::Crypt.issue_token({ node_id: 'test' }, ttl: 120)
      decoded = Legion::Crypt::JWT.decode(token)
      expect(decoded[:exp] - decoded[:iat]).to eq(120)
    end
  end

  describe '.verify_token' do
    it 'verifies an HS256 token' do
      token = Legion::Crypt.issue_token({ node_id: 'verify-test' })
      result = Legion::Crypt.verify_token(token)
      expect(result[:node_id]).to eq('verify-test')
    end

    it 'verifies an RS256 token' do
      token = Legion::Crypt.issue_token({ node_id: 'rs256-test' }, algorithm: 'RS256')
      result = Legion::Crypt.verify_token(token, algorithm: 'RS256')
      expect(result[:node_id]).to eq('rs256-test')
    end

    it 'raises for expired tokens' do
      token = Legion::Crypt.issue_token({ node_id: 'expired' }, ttl: -1)
      expect do
        Legion::Crypt.verify_token(token)
      end.to raise_error(Legion::Crypt::JWT::ExpiredTokenError)
    end

    it 'round-trips correctly' do
      payload = { node_id: 'round-trip', extensions: %w[lex-redis lex-http] }
      token = Legion::Crypt.issue_token(payload)
      result = Legion::Crypt.verify_token(token)
      expect(result[:node_id]).to eq('round-trip')
      expect(result[:extensions]).to eq(%w[lex-redis lex-http])
    end

    it 'honors disabled verification after replacing live JWT configuration' do
      token = Legion::Crypt.issue_token({ node_id: 'expired' }, ttl: -1)
      replacement = Legion::Settings[:crypt].merge(
        jwt: Legion::Settings[:crypt][:jwt].merge(verify_expiration: false, verify_issuer: false, issuer: 'other')
      )
      Legion::Settings.set_prop(:crypt, replacement)
      expect(Legion::Crypt.verify_token(token)[:node_id]).to eq('expired')

      Legion::Settings[:crypt][:jwt][:verify_expiration] = true
      expect { Legion::Crypt.verify_token(token) }.to raise_error(Legion::Crypt::JWT::ExpiredTokenError)
    end
  end
end

RSpec.describe Legion::Crypt do
  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:requests) { [] }
  let(:events) { [] }
  let(:revoked_lease_ids) { [] }
  let(:lookup_body) { { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' } }
  let(:bootstrap_body) do
    { data: { username: 'bootstrap_user', password: 'bootstrap_pass' },
      lease_id: 'rabbitmq/creds/legionio-bootstrap/abc123', lease_duration: 300, renewable: false }
  end
  let(:identity_body) do
    { data: { username: 'identity_user', password: 'identity_pass' },
      lease_id: 'rabbitmq/creds/legionio-infra/def456', lease_duration: 604_800, renewable: true }
  end
  let(:bootstrap_lease_id) { 'rabbitmq/creds/legionio-bootstrap/abc123' }
  let(:manager) { Legion::Crypt::LeaseManager.instance }

  def json_response(data: {}, status: 200, **)
    [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
  end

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
    stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
    stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
    stubs.put('/v1/sys/leases/revoke') do |env|
      revoked_lease_ids << Legion::JSON.load(env.body)[:lease_id]
      events << :revoked
      json_response
    end
    @transport_settings = Legion::Settings.loader.settings[:transport]
  end

  after do
    Legion::Settings.loader.settings[:transport] = @transport_settings
    Legion::Crypt::Vault::ReferenceBindings.reset!
    Legion::Crypt::Vault.slots.each_value do |record|
      record.values_at(:active, :candidate, :retiring).compact.each do |session|
        session.destroy_everything!(deadline: Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2)
      end
    end
    Legion::Crypt::Vault.slots.clear
    Legion::Crypt::Vault.instance_variable_set(:@shutdown_started, false)
  end

  def boot_default_session(lease_defs: {})
    Legion::Settings[:crypt][:vault][:token] = 'fixture-token'
    Legion::Settings[:crypt][:vault][:leases] = lease_defs
    Legion::Crypt::Vault.start
    Legion::Crypt::Vault.active_session(cluster_name: nil)
  end

  def boot_with_bootstrap
    boot_default_session
    stubs.get('/v1/rabbitmq/creds/legionio-bootstrap') { json_response(data: bootstrap_body) }
    described_class.fetch_bootstrap_rmq_creds
  end

  def stub_identity(role: 'legionio-infra', body: identity_body)
    stubs.get("/v1/rabbitmq/creds/#{role}") { json_response(data: body) }
  end

  describe '.dynamic_rmq_creds?' do
    it 'returns true when the setting is true' do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = true
      expect(described_class.dynamic_rmq_creds?).to be(true)
    ensure
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false
    end

    it 'returns false when the setting is false' do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false
      expect(described_class.dynamic_rmq_creds?).to be(false)
    end

    it 'returns false when the setting is absent' do
      Legion::Settings[:crypt][:vault].delete(:dynamic_rmq_creds)
      expect(described_class.dynamic_rmq_creds?).to be(false)
    ensure
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false
    end
  end

  describe '.fetch_bootstrap_rmq_creds' do
    before do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = true
    end

    after do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false
    end

    it 'writes username to the transport connection settings' do
      boot_with_bootstrap

      expect(Legion::Settings[:transport][:connection][:user]).to eq('bootstrap_user')
    end

    it 'writes password to the transport connection settings' do
      boot_with_bootstrap

      expect(Legion::Settings[:transport][:connection][:password]).to eq('bootstrap_pass')
    end

    it 'propagates programming errors without installing bootstrap credentials' do
      session = boot_default_session
      failure = NoMethodError.new('invalid credential acquisition call')
      allow(session.logical).to receive(:read).and_raise(failure)

      expect { described_class.fetch_bootstrap_rmq_creds }.to(raise_error { |error| expect(error).to equal(failure) })
      expect(Legion::Settings[:transport][:connection][:user]).not_to eq('bootstrap_user')
      expect(session.bootstrap_lease_data(:rabbitmq)).to be_nil
    end

    it 'preserves credentials after an operational failure and permits a later acquisition' do
      boot_default_session
      calls = 0
      stubs.get('/v1/rabbitmq/creds/legionio-bootstrap') do
        calls += 1
        calls == 1 ? json_response(status: 503) : json_response(data: bootstrap_body)
      end

      described_class.fetch_bootstrap_rmq_creds
      expect(Legion::Settings[:transport][:connection][:user]).not_to eq('bootstrap_user')

      described_class.fetch_bootstrap_rmq_creds
      expect(Legion::Settings[:transport][:connection]).to include(user: 'bootstrap_user', password: 'bootstrap_pass')
    end

    context 'when the lease data arrives string-keyed' do
      before do
        boot_default_session
      end

      def string_keyed_bootstrap
        double('Secret', data: { 'username' => 'bootstrap_user_str', 'password' => 'bootstrap_pass_str' },
                      lease_id: 'rabbitmq/creds/legionio-bootstrap/str123', lease_duration: 300)
      end

      it 'writes username to transport connection settings from string key' do
        session = Legion::Crypt::Vault.active_session(cluster_name: nil)
        allow(session.logical).to receive(:read).and_return(string_keyed_bootstrap)

        described_class.fetch_bootstrap_rmq_creds

        expect(Legion::Settings[:transport][:connection][:user]).to eq('bootstrap_user_str')
      end

      it 'writes password to transport connection settings from string key' do
        session = Legion::Crypt::Vault.active_session(cluster_name: nil)
        allow(session.logical).to receive(:read).and_return(string_keyed_bootstrap)

        described_class.fetch_bootstrap_rmq_creds

        expect(Legion::Settings[:transport][:connection][:password]).to eq('bootstrap_pass_str')
      end
    end

    context 'when vault is not connected' do
      before { Legion::Settings[:crypt][:vault][:connected] = false }

      it 'returns nil without reading from Vault' do
        expect(described_class.fetch_bootstrap_rmq_creds).to be_nil
        expect(requests.none? { |entry| entry[:path] == '/v1/rabbitmq/creds/legionio-bootstrap' }).to be(true)
      end
    end

    context 'when dynamic_rmq_creds? is false' do
      before { Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false }

      it 'returns nil without reading from Vault' do
        expect(described_class.fetch_bootstrap_rmq_creds).to be_nil
        expect(requests.none? { |entry| entry[:path] == '/v1/rabbitmq/creds/legionio-bootstrap' }).to be(true)
      end
    end
  end

  describe '.swap_to_identity_creds' do
    let(:transport_connection) do
      double('Legion::Transport::Connection', force_reconnect: true, session_open?: true)
    end
    let(:previous_body) do
      { data: { username: 'previous_user', password: 'previous_pass' },
        lease_id: 'rabbitmq/creds/previous/old789', lease_duration: 300, renewable: false }
    end

    before do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = true
      stub_const('Legion::Transport::Connection', transport_connection)
    end

    after do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false
    end

    it 'does not acquire credentials when Vault is disconnected' do
      Legion::Settings[:crypt][:vault][:connected] = false

      described_class.swap_to_identity_creds(mode: :agent)

      expect(requests.none? { |entry| entry[:path].start_with?('/v1/rabbitmq/creds/') }).to be(true)
    end

    it 'does not acquire credentials when dynamic credentials are disabled' do
      Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false

      described_class.swap_to_identity_creds(mode: :agent)

      expect(requests.none? { |entry| entry[:path].start_with?('/v1/rabbitmq/creds/') }).to be(true)
    end

    it 'does not acquire credentials in lite mode' do
      boot_with_bootstrap

      described_class.swap_to_identity_creds(mode: :lite)

      expect(requests.none? { |entry| entry[:path] == '/v1/rabbitmq/creds/legionio-infra' }).to be(true)
    end

    { agent: 'legionio-infra', infra: 'legionio-infra', worker: 'legionio-worker', custom: 'legionio-custom' }.each do |mode, role|
      it "acquires the #{role} role for #{mode} mode" do
        boot_with_bootstrap
        stub_identity(role: role)

        described_class.swap_to_identity_creds(mode: mode)

        expect(manager.fetch(:rabbitmq, :username)).to eq('identity_user')
      end
    end

    it 'publishes credentials and revokes bootstrap only after the new session is confirmed open' do
      boot_with_bootstrap
      stub_identity
      allow(transport_connection).to receive(:force_reconnect) {
        events << :reconnect
        true
      }
      allow(transport_connection).to receive(:session_open?) {
        events << :open
        true
      }

      described_class.swap_to_identity_creds(mode: :agent)

      expect(events).to eq(%i[reconnect open revoked])
      expect(Legion::Settings[:transport][:connection]).to include(user: 'identity_user', password: 'identity_pass')
      expect(manager.active_leases[:rabbitmq][:lease_id]).to eq('rabbitmq/creds/legionio-infra/def456')
    end

    it 'publishes into registered destinations without removing existing connection options' do
      boot_with_bootstrap
      stub_identity

      described_class.swap_to_identity_creds(mode: :agent)

      expect(Legion::Settings[:transport][:connection]).to include(user: 'identity_user', password: 'identity_pass', vhost: '/')
    end

    it 'succeeds at the session level when no transport destinations are registered' do
      boot_default_session
      stub_identity
      Legion::Settings.loader.settings.delete(:transport)

      described_class.swap_to_identity_creds(mode: :agent)

      expect(manager.fetch(:rabbitmq, :username)).to eq('identity_user')
      expect(revoked_lease_ids).to be_empty
    end

    it 'installs string-keyed candidate credentials through the same transaction' do
      boot_with_bootstrap
      session = Legion::Crypt::Vault.active_session(cluster_name: nil)
      allow(session.logical).to receive(:read).and_return(
        double('Secret', data: { 'username' => 'identity_user_str', 'password' => 'identity_pass_str' },
                      lease_id: 'rabbitmq/creds/legionio-infra/str456', lease_duration: 604_800,
                      renewable?: true)
      )

      described_class.swap_to_identity_creds(mode: :agent)

      expect(Legion::Settings[:transport][:connection]).to include(user: 'identity_user_str', password: 'identity_pass_str')
      expect(revoked_lease_ids).to eq([bootstrap_lease_id])
    end

    it 'retains bootstrap and existing settings when acquisition returns no response' do
      boot_with_bootstrap
      stubs.get('/v1/rabbitmq/creds/legionio-infra') { json_response(status: 404) }

      expect { described_class.swap_to_identity_creds(mode: :agent) }
        .to raise_error(RuntimeError, /handoff failed/)

      expect(Legion::Settings[:transport][:connection]).to include(user: 'bootstrap_user', password: 'bootstrap_pass')
      expect(revoked_lease_ids).to be_empty
      described_class.revoke_bootstrap_lease
      expect(revoked_lease_ids).to eq([bootstrap_lease_id])
    end

    it 'installs credentials without requiring a reconnect when the transport consumer is absent' do
      hide_const('Legion::Transport::Connection')
      boot_with_bootstrap
      stub_identity

      described_class.swap_to_identity_creds(mode: :agent)

      expect(manager.fetch(:rabbitmq, :username)).to eq('identity_user')
      expect(revoked_lease_ids).to eq([bootstrap_lease_id])
    end

    context 'with an existing managed lease' do
      before do
        # Raw loader-root destinations the switch publications can write to
        # (the consumer is currently on the previous credential pair).
        Legion::Settings.loader.settings[:transport] = {
          connection: { vhost: '/', user: 'previous_user', password: 'previous_pass' }
        }
        stubs.get('/v1/rabbitmq/creds/previous') { json_response(data: previous_body) }
        boot_default_session(lease_defs: { rabbitmq: { path: 'rabbitmq/creds/previous' } })
      end

      context 'when the session remains closed through the reconnect wait' do
        before do
          stubs.get('/v1/rabbitmq/creds/legionio-infra') { json_response(data: identity_body) }
          allow(transport_connection).to receive(:session_open?).and_return(false)
        end

        it 'rolls settings back to the previous credential, revokes the superseded lease, and keeps the candidate for re-verification' do
          expect { described_class.swap_to_identity_creds(mode: :agent) }
            .to raise_error(RuntimeError, /handoff failed/)

          expect(Legion::Settings[:transport][:connection]).to include(user: 'previous_user', password: 'previous_pass')
          expect(revoked_lease_ids).to eq(['rabbitmq/creds/previous/old789'])
          expect(manager.active_leases[:rabbitmq][:lease_id]).to eq('rabbitmq/creds/legionio-infra/def456')
        end
      end

      context 'when the reconnect raises' do
        before do
          stubs.get('/v1/rabbitmq/creds/legionio-infra') { json_response(data: identity_body) }
          allow(transport_connection).to receive(:force_reconnect).and_raise(IOError, 'connection failed')
        end

        it 'rolls settings back to the previous credential and keeps the candidate for re-verification' do
          expect { described_class.swap_to_identity_creds(mode: :agent) }
            .to raise_error(RuntimeError, /handoff failed/)

          expect(Legion::Settings[:transport][:connection]).to include(user: 'previous_user', password: 'previous_pass')
          expect(revoked_lease_ids).to eq(['rabbitmq/creds/previous/old789'])
          expect(manager.active_leases[:rabbitmq][:lease_id]).to eq('rabbitmq/creds/legionio-infra/def456')
        end
      end

      [nil, { username: 'incomplete' }, { password: 'incomplete' }].each do |data|
        context "when the acquired candidate has incomplete credentials #{data.inspect}" do
          before do
            stubs.get('/v1/rabbitmq/creds/legionio-bootstrap') { json_response(data: bootstrap_body) }
            described_class.fetch_bootstrap_rmq_creds
            stubs.get('/v1/rabbitmq/creds/legionio-infra') { json_response(data: data.nil? ? {} : data) }
          end

          it 'raises without publishing, reconnecting, or revoking anything' do
            expect { described_class.swap_to_identity_creds(mode: :agent) }
              .to raise_error(RuntimeError, /handoff failed/)

            expect(Legion::Settings[:transport][:connection]).to include(user: 'bootstrap_user', password: 'bootstrap_pass')
            expect(manager.fetch(:rabbitmq, :username)).to eq('previous_user')
            expect(transport_connection).not_to have_received(:force_reconnect)
            expect(revoked_lease_ids).to be_empty
          end
        end
      end
    end
  end

  describe '.revoke_bootstrap_lease' do
    before { Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = true }

    after { Legion::Settings[:crypt][:vault][:dynamic_rmq_creds] = false }

    def bootstrap_session
      boot_default_session
      stubs.get('/v1/rabbitmq/creds/legionio-bootstrap') { json_response(data: bootstrap_body) }
      described_class.fetch_bootstrap_rmq_creds
      Legion::Crypt::Vault.active_session(cluster_name: nil)
    end

    it 'is a no-op when no session is active' do
      described_class.revoke_bootstrap_lease

      expect(revoked_lease_ids).to be_empty
    end

    it 'is a no-op when the session tracks no bootstrap lease' do
      boot_default_session

      described_class.revoke_bootstrap_lease

      expect(revoked_lease_ids).to be_empty
    end

    it 'revokes the tracked bootstrap lease exactly once' do
      bootstrap_session

      described_class.revoke_bootstrap_lease
      expect(revoked_lease_ids).to eq([bootstrap_lease_id])

      described_class.revoke_bootstrap_lease
      expect(revoked_lease_ids).to eq([bootstrap_lease_id])
    end

    it 'propagates programming errors without discarding the lease needed for cleanup' do
      session = bootstrap_session
      failure = ArgumentError.new('invalid revocation call')
      allow(session).to receive(:revoke_bootstrap_lease).and_raise(failure)

      expect { described_class.revoke_bootstrap_lease }.to(raise_error { |error| expect(error).to equal(failure) })
      expect(session.bootstrap_lease_data(:rabbitmq)).not_to be_nil
    end

    it 'clears bootstrap tracking after a handled timeout so the lease can expire naturally' do
      session = bootstrap_session
      allow(session.sys).to receive(:revoke).and_raise(Timeout::Error)

      described_class.revoke_bootstrap_lease

      expect(session.bootstrap_lease_data(:rabbitmq)).to be_nil
      expect(revoked_lease_ids).to be_empty
    end
  end
end
