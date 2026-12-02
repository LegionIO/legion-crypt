# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/vault/client'
require 'tempfile'

# A bare host that mixes in the Client module, standing in for a Vault::Session.
# It supplies the host `token` (the token the module sends when a caller passes no
# explicit token) and an optional `destroyed?` gate that makes shutdown terminal.
class VaultClientHost
  include Legion::Crypt::Vault::Client

  attr_accessor :token, :destroyed

  def destroyed?
    @destroyed
  end

  def initialize(token: nil, **configure)
    @token = token
    @destroyed = false
    vault_client_configure(**configure)
  end
end

RSpec.describe Legion::Crypt::Vault::Client do
  let(:address) { 'https://vault.example:8200' }
  let(:host) { VaultClientHost.new(token: 'initial-token', address: address, namespace: 'tenant/team') }
  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:connections) { [] }

  before do
    allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
      connection = original.call(**options) do |builder|
        configure.call(builder)
        builder.adapter :test, stubs
      end
      allow(connection).to receive(:close).and_call_original
      connections << connection
      connection
    end
  end

  def json_response(data:, status: 200, **)
    [status, { 'Content-Type' => 'application/json' }, Legion::JSON.dump(data)]
  end

  def certificate_for(key:, common_name:, serial:, **)
    OpenSSL::X509::Certificate.new.tap do |certificate|
      certificate.version = 2
      certificate.serial = serial
      certificate.subject = OpenSSL::X509::Name.parse("/CN=#{common_name}")
      certificate.issuer = certificate.subject
      certificate.public_key = key.public_key
      certificate.not_before = Time.now - 60
      certificate.not_after = Time.now + 3600
      factory = OpenSSL::X509::ExtensionFactory.new(certificate, certificate)
      certificate.add_extension(factory.create_extension('basicConstraints', 'CA:TRUE', true))
      certificate.add_extension(factory.create_extension('keyUsage', 'keyCertSign,digitalSignature', true))
      certificate.sign(key, OpenSSL::Digest.new('SHA256'))
    end
  end

  describe 'logical secrets' do
    it 'decodes nested symbol keys and dynamic-secret lease metadata without inventing auth' do
      stubs.get('/v1/database/creds/app') do |env|
        expect(env.request_headers).to include('X-Vault-Token' => 'initial-token', 'X-Vault-Namespace' => 'tenant/team')
        json_response(data: {
                        data: { username: 'app-user', credentials: { password: 'secret-value' } },
                        lease_id: 'database/creds/app/lease-1', lease_duration: 120, renewable: true
                      })
      end

      secret = host.logical_read(path: 'database/creds/app')
      expect(secret.data).to eq(username: 'app-user', credentials: { password: 'secret-value' })
      expect(secret.lease_id).to eq('database/creds/app/lease-1')
      expect(secret.lease_duration).to eq(120)
      expect(secret).to be_renewable
      expect(secret.auth).to be_nil
      expect(secret.inspect).not_to include('secret-value')
    end

    it 'sends JSON PUT bodies and decodes authentication rather than treating them as secret data' do
      stubs.put('/v1/auth/approle/login') do |env|
        expect(env.request_headers['Content-Type']).to eq('application/json')
        expect(Legion::JSON.load(env.body)).to eq(role_id: 'role-id', secret_id: 'secret-id')
        json_response(data: {
                        auth: { client_token: 'login-token', lease_duration: 300, renewable: true,
                                policies: %w[default application], metadata: { role: { name: 'application' } } }
                      })
      end

      secret = host.logical_write(path: 'auth/approle/login', data: { role_id: 'role-id', secret_id: 'secret-id' })
      expect(secret.data).to be_nil
      expect(secret.auth.client_token).to eq('login-token')
      expect(secret.auth.lease_duration).to eq(300)
      expect(secret.auth).to be_renewable
      expect(secret.auth.policies).to eq(%w[default application])
      expect(secret.auth.metadata).to eq(role: { name: 'application' })
      expect(secret.auth.inspect).not_to include('login-token')
    end

    it 'treats a missing secret as nil even when the 404 body is not JSON' do
      stubs.get('/v1/secret/missing') { [404, { 'Content-Type' => 'text/plain' }, 'not found'] }
      expect(host.logical_read(path: 'secret/missing')).to be_nil
    end

    it 'does not manufacture a secret for an empty successful response' do
      stubs.put('/v1/secret/empty') { [204, {}, ''] }
      stubs.get('/v1/secret/empty') { [200, {}, ''] }
      expect(host.logical_write(path: 'secret/empty', data: {})).to be_nil
      expect(host.logical_read(path: 'secret/empty')).to be_nil
    end

    it 'deletes secrets and propagates denial instead of reporting success' do
      stubs.delete('/v1/secret/old') { [204, {}, ''] }
      stubs.delete('/v1/secret/protected') { json_response(data: { errors: ['permission denied'] }, status: 403) }
      expect(host.logical_delete(path: 'secret/old')).to be(true)
      expect { host.logical_delete(path: 'secret/protected') }.to raise_error(Legion::Crypt::Vault::HTTPClientError)
    end
  end

  describe 'request credentials and paths' do
    it 'sends the host token by default, lets an explicit token option override it, and reuses the connection' do
      observed = []
      stubs.get('/v1/secret/value') do |env|
        observed << env.request_headers['X-Vault-Token']
        json_response(data: { data: { value: 'ok' } })
      end
      host.logical_read(path: 'secret/value')
      host.request(method: :get, path: 'secret/value', token: 'explicit-token')
      host.token = nil
      host.logical_read(path: 'secret/value')

      expect(observed).to eq(['initial-token', 'explicit-token', nil])
      expect(connections.size).to eq(1)
      expect(host.inspect).not_to include('initial-token')
    end

    it 'strips any caller-supplied token header in favor of the host token' do
      observed = []
      stubs.get('/v1/secret/value') do |env|
        observed << env.request_headers['X-Vault-Token']
        json_response(data: { data: { value: 'ok' } })
      end
      host.request(method: :get, path: 'secret/value', headers: { 'X-Vault-Token' => 'spoofed' })
      expect(observed).to eq(['initial-token'])
    end

    it 'preserves a raw Kerberos body and Authorization while keeping the configured namespace' do
      body = "{\n}\n"
      stubs.put('/v1/auth/kerberos/login') do |env|
        expect(env.body).to eq(body)
        expect(env.request_headers).to include('Authorization' => 'Negotiate kerberos-ticket',
                                               'X-Vault-Token' => 'initial-token', 'X-Vault-Namespace' => 'tenant/team')
        json_response(data: { auth: { client_token: 'kerberos-token', renewable: false } })
      end
      result = host.put(path: '/v1/auth/kerberos/login', body: body, headers: { 'Authorization' => 'Negotiate kerberos-ticket' })
      expect(result).to eq(auth: { client_token: 'kerberos-token', renewable: false })
      expect(Legion::Crypt::Vault::Client::Secret.decode(data: result).auth).not_to be_renewable
    end

    it 'escapes reserved characters and dot segments without flattening the path hierarchy' do
      stubs.get('/v1/secret/team%20space/%2E%2E/100%25%3Fx%23frag') do |env|
        expect(env.url.path).to eq('/v1/secret/team%20space/%2E%2E/100%25%3Fx%23frag')
        expect(env.url.query).to be_nil
        expect(env.url.fragment).to be_nil
        json_response(data: { data: { found: true } })
      end
      expect(host.logical_read(path: 'secret/team space/../100%?x#frag').data).to eq(found: true)
    end

    it 'never sends Vault credentials to a host supplied as a logical path' do
      stubs.get('/v1/https%3A//attacker.invalid/secret') do |env|
        expect(env.url.host).to eq('vault.example')
        expect(env.url.scheme).to eq('https')
        json_response(data: { data: { found: true } })
      end
      expect(host.logical_read(path: 'https://attacker.invalid/secret').data).to eq(found: true)
    end

    it 'distinguishes a mount named v1 from an absolute API prefix' do
      stubs.get('/v1/v1/data/entry') { json_response(data: { data: { data: { value: 'versioned' } } }) }
      expect(host.kv_read(mount: 'v1', path: 'entry').data).to eq(value: 'versioned')
    end

    it 'rejects credentials embedded in a configured address without putting them in the error message' do
      expect { VaultClientHost.new(address: 'https://user:password@vault.example:8200') }
        .to raise_error(ArgumentError) { |error| expect(error.message).not_to include('password') }
    end
  end

  describe 'KV version 2' do
    it 'unwraps the data envelope while preserving outer lease and auth metadata' do
      stubs.get('/v1/team/secret/data/application/config') do
        json_response(data: {
                        data: { data: { database: { password: 'kv-password' } }, metadata: { version: 3 } },
                        lease_id: 'kv-lease', lease_duration: 30, renewable: true,
                        auth: { client_token: 'kv-token', policies: ['application'] }
                      })
      end
      secret = host.kv_read(mount: '/team/secret/', path: 'application/config')
      expect(secret.data).to eq(database: { password: 'kv-password' })
      expect(secret.lease_id).to eq('kv-lease')
      expect(secret.lease_duration).to eq(30)
      expect(secret).to be_renewable
      expect(secret.auth.client_token).to eq('kv-token')
    end

    it 'trims only boundary slashes without changing Unicode or internal separators' do
      stubs.get('/v1/t%C3%ABam//secret/data/application') do
        json_response(data: { data: { data: { value: 'found' } } })
      end
      expect(host.kv_read(mount: '///tëam//secret///', path: 'application').data).to eq(value: 'found')
    end

    it 'writes the KV envelope with PUT and reads metadata without unwrapping it' do
      stubs.put('/v1/secret/data/application/config') do |env|
        expect(Legion::JSON.load(env.body)).to eq(data: { enabled: true })
        json_response(data: { data: { version: 4 } })
      end
      stubs.get('/v1/secret/metadata/application/config') do
        json_response(data: { data: { current_version: 4, custom_metadata: { owner: 'operations' } } })
      end
      expect(host.kv_write(mount: 'secret', path: 'application/config', data: { enabled: true }).data).to eq(version: 4)
      expect(host.kv_read_metadata(mount: 'secret', path: 'application/config').data).to eq(current_version: 4, custom_metadata: { owner: 'operations' })
    end

    it 'returns nil for missing KV values and metadata but does not hide access denial' do
      stubs.get('/v1/secret/data/missing') { [404, {}, ''] }
      stubs.get('/v1/secret/metadata/missing') { [404, {}, ''] }
      stubs.get('/v1/secret/data/protected') { json_response(data: { errors: ['denied'] }, status: 403) }
      expect(host.kv_read(mount: 'secret', path: 'missing')).to be_nil
      expect(host.kv_read_metadata(mount: 'secret', path: 'missing')).to be_nil
      expect { host.kv_read(mount: 'secret', path: 'protected') }.to raise_error(Legion::Crypt::Vault::HTTPClientError)
    end
  end

  describe 'system and token endpoints' do
    it 'reads initialized health and symbol-keyed mounts' do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
      stubs.get('/v1/sys/mounts') { json_response(data: { data: { 'secret/': { type: 'kv', options: { version: '2' } } } }) }
      expect(host.health_initialized?).to be(true)
      expect(host.mounts).to eq('secret/': { type: 'kv', options: { version: '2' } })
    end

    it 'renews and revokes the exact lease ID in JSON rather than placing it in the URL' do
      lease_id = 'database/creds/application/lease-1'
      stubs.put('/v1/sys/leases/renew') do |env|
        expect(Legion::JSON.load(env.body)).to eq(lease_id: lease_id)
        json_response(data: { lease_id: lease_id, lease_duration: 600, renewable: true })
      end
      stubs.put('/v1/sys/leases/revoke') do |env|
        expect(Legion::JSON.load(env.body)).to eq(lease_id: lease_id)
        [204, {}, '']
      end
      renewed = host.sys_renew(lease_id: lease_id)
      expect(renewed.lease_id).to eq(lease_id)
      expect(renewed.lease_duration).to eq(600)
      expect(renewed).to be_renewable
      expect(host.sys_revoke(lease_id: lease_id)).to be(true)
    end

    it 'renews and revokes the current token with empty JSON objects' do
      stubs.put('/v1/auth/token/renew-self', '{}') do
        json_response(data: { auth: { client_token: 'renewed-token', lease_duration: 900, renewable: true } })
      end
      stubs.put('/v1/auth/token/revoke-self', '{}') do |env|
        expect(env.request_headers['X-Vault-Token']).to eq('renewed-token')
        [204, {}, '']
      end
      renewed = host.renew_own_token
      expect(renewed.auth.lease_duration).to eq(900)
      expect(renewed.auth).to be_renewable
      host.token = renewed.auth.client_token
      expect(host.revoke_own_token).to be(true)
    end

    it 'looks up a token and returns symbol-keyed data' do
      stubs.get('/v1/auth/token/lookup-self') do |env|
        expect(env.request_headers['X-Vault-Token']).to eq('initial-token')
        json_response(data: { data: { accessors: ['accessor-1'], entity_id: 'entity-1' } })
      end
      expect(host.token_lookup(token: 'initial-token')).to eq(data: { accessors: ['accessor-1'], entity_id: 'entity-1' })
    end
  end

  describe 'HTTP and transport failures' do
    it 'exposes HTTP status, address, and Vault error messages to permission handlers' do
      stubs.get('/v1/secret/denied') { json_response(data: { errors: ['permission denied', 'policy required'] }, status: 403) }
      expect { host.logical_read(path: 'secret/denied') }.to raise_error(Legion::Crypt::Vault::HTTPClientError) do |error|
        expect(error.code).to eq(403)
        expect(error.address).to eq(address)
        expect(error.errors).to eq(['permission denied', 'policy required'])
        expect(error.message).to include('403', 'permission denied', 'policy required')
      end
    end

    it 'keeps standby status recognizable even without a JSON error envelope' do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, standby: true }, status: 429) }
      expect { host.request(method: :get, path: 'sys/health') }.to raise_error(Legion::Crypt::Vault::HTTPClientError) do |error|
        expect(error.code).to eq(429)
        expect(error.message).to include('429')
      end
    end

    it 'recognizes standby health codes as initialized via health_initialized?' do
      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, standby: true }, status: 429) }
      expect(host.health_initialized?).to be(true)
    end

    it 'classifies proxy HTML failures as server errors, not JSON parse errors' do
      stubs.get('/v1/sys/health') { [503, { 'Content-Type' => 'text/html' }, '<html>service unavailable</html>'] }
      expect { host.health_initialized? }.to raise_error(Legion::Crypt::Vault::HTTPServerError) do |error|
        expect(error.code).to eq(503)
        expect(error.message).to include('503', 'service unavailable')
      end
    end

    it 'classifies malformed client-error bodies and does not treat raw PUT 404 as a missing read' do
      stubs.put('/v1/auth/kerberos/login') { [404, {}, 'not JSON'] }
      expect { host.put(path: 'auth/kerberos/login', body: '{}') }.to raise_error(Legion::Crypt::Vault::HTTPClientError) do |error|
        expect(error.code).to eq(404)
        expect(error.errors).to eq(['not JSON'])
      end
    end

    it 'does not follow redirects and forward Vault credentials to another origin' do
      stubs.get('/v1/secret/redirect') { [302, { 'Location' => 'https://attacker.invalid/secret' }, ''] }
      expect { host.logical_read(path: 'secret/redirect') }.to raise_error(Legion::Crypt::Vault::HTTPError) do |error|
        expect(error.code).to eq(302)
      end
      expect(connections.size).to eq(1)
    end

    it 'surfaces malformed successful responses and transport timeouts rather than returning empty secrets' do
      stubs.get('/v1/secret/invalid') { [200, {}, 'not JSON'] }
      stubs.get('/v1/secret/slow') { raise Faraday::TimeoutError, 'request timed out' }
      expect { host.logical_read(path: 'secret/invalid') }.to raise_error(Legion::JSON::ParseError)
      expect { host.logical_read(path: 'secret/slow') }.to raise_error(Faraday::TimeoutError)
    end
  end

  describe 'connection configuration and retirement' do
    let(:private_key) { OpenSSL::PKey::RSA.generate(2048) }
    let(:certificate) { certificate_for(key: private_key, common_name: 'vault.example', serial: 1) }

    it 'applies the configured address, verification, and finite timeouts to requests' do
      observed = []
      stubs.get('/v1/secret/value') do |env|
        observed << [env.url.host, env.ssl.verify, env.request.open_timeout, env.request.read_timeout, env.request.write_timeout]
        json_response(data: { data: { value: 'ok' } })
      end
      host.logical_read(path: 'secret/value')
      expect(observed).to eq([['vault.example', true, 5, 5, 5]])
    end

    it 'applies a disabled-verification, shorter-timeout configuration to a differently configured host' do
      observed = []
      stubs.get('/v1/secret/value') do |env|
        observed << [env.ssl.verify, env.request.open_timeout, env.request.read_timeout, env.request.write_timeout]
        json_response(data: { data: { value: 'ok' } })
      end
      relaxed = VaultClientHost.new(address: address, timeout: 2, tls: { verify: 'none' })
      relaxed.logical_read(path: 'secret/value')
      expect(observed).to eq([[false, 2, 2, 2]])
    end

    it 'loads CA and mutual-TLS material from PEM' do
      observed = []
      stubs.get('/v1/sys/health') do |env|
        observed << [env.ssl.cert_store.verify(certificate),
                     env.ssl.client_cert.verify(private_key.public_key),
                     env.ssl.client_key.public_key.to_der]
        expect(env.ssl.verify).to be(true)
        json_response(data: { initialized: true })
      end
      mtls = VaultClientHost.new(address: address,
                                 tls:     { verify: 'mutual', ca: certificate.to_pem,
                                        cert: certificate.to_pem, key: private_key.to_pem })
      mtls.health_initialized?
      expect(observed).to eq([[true, true, private_key.public_key.to_der]])
    end

    it 'loads client certificates and keys from paths while passing the CA path to the transport' do
      Tempfile.create(['vault-certificate', '.pem']) do |cert_file|
        Tempfile.create(['vault-key', '.pem']) do |key_file|
          cert_file.write(certificate.to_pem)
          cert_file.flush
          key_file.write(private_key.to_pem)
          key_file.flush
          stubs.get('/v1/sys/health') do |env|
            expect(env.ssl.ca_file).to eq(cert_file.path)
            expect(env.ssl.client_cert.verify(private_key.public_key)).to be(true)
            expect(env.ssl.client_key.public_key.to_der).to eq(private_key.public_key.to_der)
            json_response(data: { initialized: true })
          end
          pathed = VaultClientHost.new(address: address,
                                       tls:     { verify: 'mutual', ca: cert_file.path,
                                              cert: cert_file.path, key: key_file.path })
          expect(pathed.health_initialized?).to be(true)
        end
      end
    end

    it 'accepts OpenSSL identity objects without converting them into file names' do
      stubs.get('/v1/sys/health') do |env|
        expect(env.ssl.client_cert.verify(private_key.public_key)).to be(true)
        signature = env.ssl.client_key.sign('SHA256', 'TLS identity')
        expect(certificate.public_key.verify('SHA256', signature, 'TLS identity')).to be(true)
        json_response(data: { initialized: true })
      end
      identity = VaultClientHost.new(address: address, tls: { verify: 'mutual', cert: certificate, key: private_key })
      expect(identity.health_initialized?).to be(true)
    end

    it 'honors explicitly disabled TLS verification' do
      stubs.get('/v1/sys/health') do |env|
        expect(env.ssl.verify).to be(false)
        json_response(data: { initialized: true })
      end
      plain = VaultClientHost.new(address: address, tls: { verify: 'none' })
      expect(plain.health_initialized?).to be(true)
    end

    it 'rejects unbounded and non-positive timeouts instead of silently disabling transport deadlines' do
      expect { VaultClientHost.new(address: address, timeout: Float::INFINITY) }.to raise_error(ArgumentError, /finite/)
      expect { VaultClientHost.new(address: address, timeout: 0) }.to raise_error(ArgumentError, /positive/)
    end

    it 'refuses requests after the connection is shut down and the host is destroyed' do
      stubs.get('/v1/secret/value') { json_response(data: { data: { value: 'ok' } }) }
      host.logical_read(path: 'secret/value')
      host.vault_client_shutdown
      host.destroyed = true

      expect { host.logical_read(path: 'secret/value') }.to raise_error(IOError, /shut down/)
      expect { host.put(path: 'auth/token/revoke-self', body: '{}') }.to raise_error(IOError, /shut down/)
      expect(connections.size).to eq(1)
      expect(connections.first).to have_received(:close).once
    end

    it 'does not create a connection when the host is already destroyed' do
      host.destroyed = true
      expect { host.health_initialized? }.to raise_error(IOError, /shut down/)
      expect(connections).to be_empty
    end
  end
end
