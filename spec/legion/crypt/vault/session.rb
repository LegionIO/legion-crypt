# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/vault/session'

RSpec.describe Legion::Crypt::Vault::Session do
  let(:address) { 'http://vault.example:8200' }
  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:requests) { [] }
  let(:cluster_name) { :primary }
  let(:lease_defs) { {} }
  let(:strategy) { double('auth strategy') }
  let(:initial_grant) { grant(token: 'old-token') }
  let(:minted) { true }
  let(:lookup_body) { { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' } }

  let(:auth_method) { 'kerberos' }

  subject(:session) do
    described_class.new(cluster_name: cluster_name, address: address, auth_method: auth_method,
                        lease_defs: lease_defs, minted: minted)
  end

  def grant(token:, renewable: true, ttl: 3600)
    Legion::Crypt::Vault::Grant.new(data: { client_token: token, lease_duration: ttl, renewable: renewable,
                                                   metadata: { username: 'user@EXAMPLE.COM' } })
  end

  def json_response(data: {}, status: 200, **)
    [status, { 'Content-Type' => 'application/json' }, data.empty? ? '' : Legion::JSON.dump(data)]
  end

  before do
    Legion::Settings[:crypt][:vault][:clusters] = { primary: { auth_method: 'kerberos', token: nil } }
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
    allow(strategy).to receive(:authenticate).and_return(initial_grant)
    allow(strategy).to receive(:can_reauth?).and_return(true)
    allow(Thread).to receive(:new).and_return(instance_double(Thread, alive?: true, :name= => nil, join: nil))
  end

  describe 'construction' do
    it 'inherits the registered operation_timeout when no explicit timeout is given' do
      Legion::Settings[:crypt][:vault][:operation_timeout] = 17

      session = described_class.new(cluster_name: cluster_name, address: address, auth_method: auth_method,
                                    lease_defs: lease_defs, minted: minted)

      expect(session.timeout).to eq(17)
    end
  end

  describe '#activate!' do
    context 'minted (auth strategy)' do
      it 'authenticates through the strategy with the session as host and installs the grant' do
        stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }

        session.activate!(auth: strategy)

        expect(strategy).to have_received(:authenticate).with(host: session)
        expect(session.token).to eq('old-token')
        expect(session.principal).to eq('user@EXAMPLE.COM')
        expect(session.minted?).to be(true)
        expect(session.grant_hash).to include(token: 'old-token', lease_duration: 3600, renewable: true)
        # No explicit max on this grant: the maximum is UNKNOWN (nil), not an
        # assumed system default — rotation is driven by the live expiry and the
        # renewal-extension signals, not a guessed ceiling.
        expect(session.token_max_ttl).to be_nil
      end

      it 'treats a failed lookup-self as operational and still completes activation' do
        stubs.get('/v1/auth/token/lookup-self') { json_response(status: 503) }

        expect { session.activate!(auth: strategy) }.not_to raise_error
        expect(session.token).to eq('old-token')
      end

      it 'propagates a strategy auth failure to the caller' do
        allow(strategy).to receive(:authenticate).and_raise(Legion::Crypt::Vault::Auth::AuthError, 'denied')

        expect { session.activate!(auth: strategy) }.to raise_error(Legion::Crypt::Vault::Auth::AuthError)
        expect(session.token).to be_nil
      end
    end

    context 'adopted (static token)' do
      let(:minted) { false }

      subject(:session) do
        described_class.new(cluster_name: cluster_name, address: address, auth_method: nil,
                            lease_defs: lease_defs, minted: minted)
      end

      it 'installs the configured token from lookup-self without an auth strategy' do
        stubs.get('/v1/auth/token/lookup-self') do |env|
          expect(env.request_headers['X-Vault-Token']).to eq('static-token')
          json_response(data: lookup_body)
        end

        session.activate!(token: 'static-token')

        expect(session.token).to eq('static-token')
        expect(session.minted?).to be(false)
        expect(session.expires_at).to be_within(5).of(Time.now + 3600)
      end

      it 'activates a non-renewable zero-TTL token without a rotation crash' do
        stubs.get('/v1/auth/token/lookup-self') do
          json_response(data: { ttl: 0, renewable: false, explicit_max_ttl: 0, policies: [], path: '' })
        end

        expect { session.activate!(token: 'static-token') }.not_to raise_error
      end

      it 'fails adoption when the token lookup is forbidden' do
        stubs.get('/v1/auth/token/lookup-self') do
          json_response(data: { errors: ['permission denied'] }, status: 403)
        end

        expect { session.activate!(token: 'static-token') }
          .to raise_error(Legion::Crypt::Vault::HTTPClientError) { |e| expect(e.code).to eq(403) }
      end
    end
  end

  describe '#start' do
    let(:lease_defs) { { postgresql: { path: 'postgresql/creds/node' } } }
    let(:lease_body) do
      { data: { username: 'pg-user', password: 'pg-secret' },
        lease_id: 'postgresql/creds/node/lease-1', lease_duration: 3600, renewable: true }
    end

    before do
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      session.activate!(auth: strategy)
    end

    it 'acquires configured leases record-only and starts the maintenance loop' do
      stubs.get('/v1/postgresql/creds/node') { json_response(data: lease_body) }

      expect(session.start).to be(true)

      expect(session.lease_data(:postgresql)).to eq(username: 'pg-user', password: 'pg-secret')
      expect(session.fetched_count).to eq(1)
      expect(session.running?).to be(true)
      # Record-only: boot acquisition caches on the session, it does not publish to settings.
      expect(requests.count { |entry| entry[:path] == '/v1/postgresql/creds/node' }).to eq(1)
    end

    it 'keeps a failed acquisition pending without failing startup' do
      stubs.get('/v1/postgresql/creds/node') { json_response(status: 503) }

      expect(session.start).to be(true)
      expect(session.lease_data(:postgresql)).to be_nil
      expect(session.fetched_count).to eq(0)
    end
  end

  describe 'token renewal' do
    before do
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      session.activate!(auth: strategy)
    end

    it 'renews the session token through its own client and publishes the extended grant state' do
      stubs.put('/v1/auth/token/renew-self') do |env|
        expect(env.request_headers['X-Vault-Token']).to eq('old-token')
        json_response(data: { auth: { client_token: 'old-token', lease_duration: 7200, renewable: true } })
      end

      session.send(:renew_token)

      expect(session.expires_at).to be_within(5).of(Time.now + 7200)
      cluster = Legion::Settings[:crypt][:vault][:clusters][:primary]
      expect(cluster[:token]).to eq('old-token')
      expect(cluster[:connected]).to be(true)
      expect(cluster[:lease_duration]).to eq(7200)
    end

    it 'marks the token dead and disconnects the grant state on a terminal rejection' do
      renewals = 0
      stubs.put('/v1/auth/token/renew-self') do
        renewals += 1
        if renewals == 1
          json_response(data: { auth: { client_token: 'old-token', lease_duration: 7200, renewable: true } })
        else
          json_response(data: { errors: ['permission denied'] }, status: 403)
        end
      end

      session.send(:renew_token)
      session.send(:renew_token)

      expect(session.token_dead?).to be(true)
      cluster = Legion::Settings[:crypt][:vault][:clusters][:primary]
      expect(cluster[:connected]).to be(false)
      # Kerberos can re-authenticate from the ticket cache: explicit re-login not required yet.
      expect(cluster[:relogin_required]).to be(false)
    end

    it 'backs off a transient renewal failure without marking the token dead' do
      stubs.put('/v1/auth/token/renew-self') { json_response(status: 503) }
      expires_before = session.expires_at

      session.send(:renew_token)

      expect(session.token_dead?).to be(false)
      expect(session.expires_at).to eq(expires_before)
    end
  end

  describe 'token death recovery' do
    before do
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      session.activate!(auth: strategy)
      # Facade-driven role: the session holds the active slot.
      session.activated
    end

    it 'mints a successor through the registry when a reauthable token is terminally rejected' do
      allow(Legion::Crypt::Vault).to receive(:request_successor).and_return(true)

      session.send(:mark_token_rejected)

      expect(session.send(:reauth_due?)).to be(true)
      session.send(:next_step).call
      expect(Legion::Crypt::Vault).to have_received(:request_successor).with(cluster_name: cluster_name, requester: session)
    end

    it 'attempts one renewal, then mints a successor when a reauthable token expires dead' do
      stubs.put('/v1/auth/token/renew-self') { json_response(data: { errors: ['invalid token'] }, status: 403) }
      allow(Legion::Crypt::Vault).to receive(:request_successor).and_return(true)
      session.instance_variable_set(:@expires_at, Time.now - 10)

      session.send(:next_step).call
      expect(session.token_dead?).to be(true)

      session.send(:next_step).call
      expect(Legion::Crypt::Vault).to have_received(:request_successor).with(cluster_name: cluster_name, requester: session)
    end

    context 'with a non-reauthable grant (LDAP)' do
      let(:auth_method) { 'ldap' }

      it 'never mints a successor for a dead token — explicit login is the only recovery' do
        allow(Legion::Crypt::Vault).to receive(:request_successor)

        session.send(:mark_token_rejected)

        expect(session.send(:reauth_due?)).to be(false)
        session.send(:next_step).call
        expect(Legion::Crypt::Vault).not_to have_received(:request_successor)
      end
    end

    it 'reaches the dethroned terminal state without a recursive locking error' do
      session.dethroned
      session.send(:mark_token_rejected)

      expect(session.send(:terminal_state?)).to be(true)
    end
  end

  describe 'proactive replacement handoff' do
    before do
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      session.activate!(auth: strategy)
      session.activated
    end

    context 'when Vault stops extending the expiry on renewal' do
      let(:initial_grant) { grant(token: 'old-token', ttl: 7200) }

      it 'starts the handoff before the token expires, not at the startup maximum' do
        # 2h grant; Vault now only extends to 1h — the effective maximum is hit.
        stubs.put('/v1/auth/token/renew-self') do
          json_response(data: { auth: { client_token: 'old-token', lease_duration: 3600, renewable: true } })
        end
        allow(Legion::Crypt::Vault).to receive(:request_successor).and_return(true)

        expect(session.send(:handoff_due?)).to be(false)

        session.send(:renew_token)

        expect(session.send(:handoff_due?)).to be(true)
        session.send(:next_step).call
        expect(Legion::Crypt::Vault).to have_received(:request_successor).with(cluster_name: cluster_name, requester: session)
      end
    end

    context 'with a non-renewable kerberos grant' do
      let(:initial_grant) { grant(token: 'old-token', renewable: false) }

      it 'starts the handoff inside the rotation budget, before the token expires' do
        allow(Legion::Crypt::Vault).to receive(:request_successor).and_return(true)
        session.instance_variable_set(:@expires_at, Time.now + 100)

        expect(session.send(:handoff_due?)).to be(true)
        session.send(:next_step).call
        expect(Legion::Crypt::Vault).to have_received(:request_successor).with(cluster_name: cluster_name, requester: session)
      end

      it 'stays put while the token is far from expiry' do
        allow(Legion::Crypt::Vault).to receive(:request_successor)

        expect(session.send(:handoff_due?)).to be(false)
        session.send(:next_step).call
        expect(Legion::Crypt::Vault).not_to have_received(:request_successor)
      end
    end

    context 'with a short-lived renewable kerberos grant' do
      let(:initial_grant) { grant(token: 'old-token', ttl: 60) }

      it 'does not hand off while the token is live — renewals, not replacement, hold it' do
        allow(Legion::Crypt::Vault).to receive(:request_successor)

        expect(session.send(:handoff_due?)).to be(false)
        session.send(:next_step).call
        expect(Legion::Crypt::Vault).not_to have_received(:request_successor)
      end

      it 'hands off once the live expiry enters the grant-scaled budget' do
        allow(Legion::Crypt::Vault).to receive(:request_successor).and_return(true)
        session.instance_variable_set(:@expires_at, Time.now + 10)

        expect(session.send(:handoff_due?)).to be(true)
      end
    end
  end

  describe '#destroy_everything!' do
    let(:lease_defs) { { postgresql: { path: 'postgresql/creds/node' } } }
    let(:lease_body) do
      { data: { username: 'pg-user', password: 'pg-secret' },
        lease_id: 'postgresql/creds/node/lease-1', lease_duration: 3600, renewable: true }
    end
    let(:log_double) { double('logger', info: nil, warn: nil, error: nil, debug: nil) }
    let(:deadline) { Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1 }

    before do
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      stubs.get('/v1/postgresql/creds/node') { json_response(data: lease_body) }
      allow(session).to receive(:log).and_return(log_double)
    end

    def activate_session!
      session.activate!(auth: strategy)
      session.start
    end

    it 'revokes the owned lease and the minted token, then retires the session' do
      activate_session!
      stubs.put('/v1/sys/leases/revoke') { json_response }
      stubs.put('/v1/auth/token/revoke-self') { json_response }

      session.destroy_everything!(deadline: deadline)

      expect(requests).to include({ method: 'PUT', path: '/v1/sys/leases/revoke' })
      expect(requests).to include({ method: 'PUT', path: '/v1/auth/token/revoke-self' })
      expect(session.destroyed?).to be(true)
      expect { session.logical_read(path: 'secret/data/any') }.to raise_error(IOError, /shut down/)
    end

    context 'with an adopted static token' do
      let(:minted) { false }
      let(:auth_method) { nil }

      it 'never revokes the token on destroy' do
        stubs.put('/v1/sys/leases/revoke') { json_response }
        session.activate!(token: 'static-token')

        session.destroy_everything!(deadline: deadline)

        expect(requests).not_to include({ method: 'PUT', path: '/v1/auth/token/revoke-self' })
        expect(session.destroyed?).to be(true)
      end
    end

    it 'reports incomplete cleanup when a lease cannot be revoked' do
      activate_session!
      stubs.put('/v1/sys/leases/revoke') { json_response(data: { errors: ['permission denied'] }, status: 403) }
      stubs.put('/v1/auth/token/revoke-self') { json_response }

      session.destroy_everything!(deadline: deadline)

      expect(session.destroyed?).to be(true)
      expect(log_double).to have_received(:error).with(/incomplete cleanup/)
    end
  end
end
