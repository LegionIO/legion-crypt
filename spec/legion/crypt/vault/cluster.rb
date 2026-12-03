# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/vault/cluster'
require 'legion/settings/resolver'

RSpec.describe Legion::Crypt::Vault::Cluster do
  let(:cluster_alpha) do
    { protocol: 'https', address: 'vault-alpha.example.com', port: 8200, token: 'token-alpha', connected: true }
  end
  let(:cluster_beta) do
    { protocol: 'https', address: 'vault-beta.example.com', port: 8200, token: 'token-beta', connected: false }
  end
  let(:cluster_gamma) do
    { protocol: 'http', address: 'vault-gamma.example.com', port: 8200, token: nil, connected: false }
  end

  let(:test_clusters) { { alpha: cluster_alpha, beta: cluster_beta, gamma: cluster_gamma } }
  let(:default_cluster) { :alpha }

  around do |example|
    original = Legion::Settings[:crypt]
    configuration = Legion::Crypt::Settings.default
    configuration[:vault].merge!(default: default_cluster, clusters: test_clusters)
    Legion::Settings.set_prop(:crypt, configuration)
    example.run
  ensure
    Legion::Settings.set_prop(:crypt, original)
  end

  let(:test_object) do
    obj = Object.new
    obj.extend(described_class)
    obj
  end

  describe '#default_cluster_name' do
    it 'returns the configured default cluster name as a symbol' do
      expect(test_object.default_cluster_name).to eq(:alpha)
    end

    context 'when default is nil' do
      let(:default_cluster) { nil }

      it 'returns the first cluster key' do
        expect(test_object.default_cluster_name).to eq(:alpha)
      end
    end
  end

  describe '#cluster' do
    it 'returns the default cluster config when no name is given' do
      expect(test_object.cluster).to eq(cluster_alpha)
    end

    it 'returns the named cluster config' do
      expect(test_object.cluster(:beta)).to eq(cluster_beta)
    end

    it 'returns nil for an unknown cluster name' do
      expect(test_object.cluster(:unknown)).to be_nil
    end
  end

  describe '#connected_clusters' do
    it 'returns only clusters with a token AND connected=true' do
      result = test_object.connected_clusters
      expect(result.keys).to eq([:alpha])
    end

    it 'excludes clusters without a token' do
      expect(test_object.connected_clusters).not_to have_key(:gamma)
    end

    it 'excludes clusters that have a token but are not connected' do
      expect(test_object.connected_clusters).not_to have_key(:beta)
    end
  end

  describe '#selected_connected_cluster_name' do
    it 'returns the named cluster when it is connected' do
      expect(test_object.selected_connected_cluster_name(:alpha)).to eq(:alpha)
    end

    it 'raises for a named cluster that is not connected' do
      expect { test_object.selected_connected_cluster_name(:beta) }.to raise_error(ArgumentError, /not connected/)
    end

    it 'prefers the configured default among connected clusters' do
      cluster_beta[:connected] = true
      cluster_beta[:token] = 'token-beta'
      expect(test_object.selected_connected_cluster_name).to eq(:alpha)
    end

    it 'falls back to the first connected cluster when the default is not connected' do
      cluster_alpha[:connected] = false
      cluster_beta[:connected] = true
      cluster_beta[:token] = 'token-beta'
      expect(test_object.selected_connected_cluster_name).to eq(:beta)
    end

    it 'returns nil when no cluster is connected' do
      cluster_alpha[:connected] = false
      expect(test_object.selected_connected_cluster_name).to be_nil
    end
  end

  describe '#resolve_cluster_name' do
    it 'resolves a given name to a symbol' do
      expect(test_object.resolve_cluster_name('beta')).to eq(:beta)
    end

    it 'resolves nil to the default cluster' do
      expect(test_object.resolve_cluster_name(nil)).to eq(:alpha)
    end
  end

  describe '#resolve_connection' do
    it 'resolves the address from protocol, address, and port' do
      params = test_object.resolve_connection(cluster_name: :alpha)
      expect(params[:address]).to eq('https://vault-alpha.example.com:8200')
      expect(params[:timeout]).to eq(Legion::Settings[:crypt][:vault][:operation_timeout])
    end

    it 'parses a full URL address, using the URL port unless an explicit port is set' do
      cluster_alpha[:protocol] = nil
      cluster_alpha[:port] = nil
      cluster_alpha[:address] = 'https://url.example.com:9000'
      expect(test_object.resolve_connection(cluster_name: :alpha)[:address]).to eq('https://url.example.com:9000')

      cluster_alpha[:port] = 9001
      expect(test_object.resolve_connection(cluster_name: :alpha)[:address]).to eq('https://url.example.com:9001')
    end

    it 'resolves an explicit namespace and inherits the vault default otherwise' do
      expect(test_object.resolve_connection(cluster_name: :alpha)[:namespace])
        .to eq(Legion::Settings[:crypt][:vault][:vault_namespace])

      cluster_alpha[:namespace] = 'tenant/team'
      expect(test_object.resolve_connection(cluster_name: :alpha)[:namespace]).to eq('tenant/team')
    end

    it 'defaults TLS verification to peer and normalizes an explicit none' do
      expect(test_object.resolve_connection(cluster_name: :alpha)[:tls][:verify]).to eq(:peer)

      cluster_alpha[:tls] = { verify: 'none' }
      expect(test_object.resolve_connection(cluster_name: :alpha)[:tls][:verify]).to eq(:none)
    end

    it 'keeps an explicit cluster peer verification when the registered default is none' do
      Legion::Settings[:crypt][:vault][:tls][:verify] = 'none'
      cluster_alpha[:tls] = { verify: 'peer' }

      expect(test_object.resolve_connection(cluster_name: :alpha)[:tls][:verify]).to eq(:peer)
    end

    it 'rejects an unknown cluster' do
      expect { test_object.resolve_connection(cluster_name: :unknown) }.to raise_error(KeyError)
    end

    it 'rejects explicitly configured TLS material that cannot be resolved' do
      cluster_beta[:tls] = { ca: 'vault://secret/missing#pem' }
      allow(Legion::Settings::Resolver).to receive(:resolve_value).and_return(nil)

      expect { test_object.resolve_connection(cluster_name: :beta) }.to raise_error(IOError, /could not be resolved/)
    end

    it 'rejects a circular Vault TLS material dependency' do
      cluster_alpha[:tls] = { ca: 'vault://secret/self#pem' }
      allow(Legion::Crypt::TLS).to receive(:resolve) { |*| test_object.resolve_connection(cluster_name: :alpha) }

      expect { test_object.resolve_connection(cluster_name: :alpha) }.to raise_error(IOError, /Circular/)
    end
  end

  describe '#cluster_healthy?' do
    it 'returns true when the probe observes an initialized Vault' do
      allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
        connection = original.call(**options) do |builder|
          configure.call(builder)
          builder.adapter(:test) do |stub|
            stub.get('/v1/sys/health') do
              [200, { 'Content-Type' => 'application/json' },
               Legion::JSON.dump({ initialized: true })]
            end
          end
        end
        connection
      end

      expect(test_object.cluster_healthy?(cluster_name: :alpha)).to be(true)
    end

    it 'treats a standby Vault as healthy' do
      allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
        connection = original.call(**options) do |builder|
          configure.call(builder)
          builder.adapter(:test) do |stub|
            stub.get('/v1/sys/health') do
              [429, { 'Content-Type' => 'application/json' },
               Legion::JSON.dump({ initialized: true, standby: true })]
            end
          end
        end
        connection
      end

      expect(test_object.cluster_healthy?(cluster_name: :alpha)).to be(true)
    end

    it 'returns false when the Vault reports not initialized' do
      allow(Faraday).to receive(:new).and_wrap_original do |original, **options, &configure|
        connection = original.call(**options) do |builder|
          configure.call(builder)
          builder.adapter(:test) do |stub|
            stub.get('/v1/sys/health') do
              [200, { 'Content-Type' => 'application/json' },
               Legion::JSON.dump({ initialized: false })]
            end
          end
        end
        connection
      end

      expect(test_object.cluster_healthy?(cluster_name: :alpha)).to be(false)
    end
  end
end
