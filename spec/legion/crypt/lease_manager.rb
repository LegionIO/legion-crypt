# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/lease_manager'

RSpec.describe Legion::Crypt::LeaseManager do
  subject(:manager) { described_class.instance }

  let(:stubs) { Faraday::Adapter::Test::Stubs.new }
  let(:lookup_body) { { ttl: 3600, renewable: true, explicit_max_ttl: 0, policies: [], path: '' } }

  before do
    allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
      original.call(**options) do |builder|
        configure.call(builder)
        builder.adapter :test, stubs
      end
    end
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

  it 'is the process-wide stateless forwarder, present with or without Vault' do
    expect(described_class.instance).to equal(manager)
    expect(manager.vault_available?).to be(false)
  end

  context 'with no Vault session' do
    it 'answers the cross-gem readers used by legion-data' do
      expect(manager.active_leases).to eq({})
      expect(manager.fetch(:postgresql, :username)).to be_nil
      expect(manager.reissue_lease(:postgresql)).to be(false)
    end

    it 'lets legion-settings leave a lease:// reference unresolved instead of raising' do
      settings = { data: { creds: { password: 'lease://postgresql#password' } } }

      expect { Legion::Settings::Resolver.resolve_secrets!(settings) }.not_to raise_error
      expect(settings[:data][:creds][:password]).to eq('lease://postgresql#password')
    end

    it 'resolves the reference on the next pass once a session has acquired the lease' do
      settings = { data: { creds: { password: 'lease://postgresql#password' } } }
      Legion::Settings::Resolver.resolve_secrets!(settings)

      stubs.get('/v1/sys/health') { json_response(data: { initialized: true, sealed: false }) }
      stubs.get('/v1/auth/token/lookup-self') { json_response(data: lookup_body) }
      stubs.get('/v1/postgresql/creds/node') do
        json_response(data: { data: { password: 'issued' }, lease_id: 'lease-1', lease_duration: 3600, renewable: true })
      end
      Legion::Settings[:crypt][:vault][:token] = 'fixture-token'
      Legion::Settings[:crypt][:vault][:leases] = { postgresql: { path: 'postgresql/creds/node' } }
      Legion::Crypt::Vault.start

      Legion::Settings::Resolver.resolve_secrets!(settings)

      expect(settings[:data][:creds][:password]).to eq('issued')
    end
  end
end
