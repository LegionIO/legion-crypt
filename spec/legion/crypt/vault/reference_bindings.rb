# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/vault/reference_bindings'

RSpec.describe Legion::Crypt::Vault::ReferenceBindings do
  subject(:bindings) { described_class }

  before do
    bindings.reset!
    # Destinations resolve against the live loader root; give the examples an
    # isolated subtree.
    Legion::Settings.loader.settings[:refs_fixture] = {
      credentials: { username: 'old-user', password: 'old-pass' },
      pools:       [{ host: 'a' }, { host: 'b' }]
    }
  end

  after do
    bindings.reset!
    Legion::Settings.loader.settings.delete(:refs_fixture)
  end

  describe '.register_ref' do
    it 'stores typed destinations for one lease key' do
      expect(bindings.register_ref(:rabbitmq, :username, %i[refs_fixture credentials username])).to be(true)
      expect(bindings.register_ref(:rabbitmq, :password, %i[refs_fixture credentials password])).to be(true)

      expect(bindings.destinations_for(:rabbitmq)).to eq(
        username: [%i[refs_fixture credentials username]],
        password: [%i[refs_fixture credentials password]]
      )
    end

    it 'accepts non-negative integers as array indexes' do
      expect(bindings.register_ref(:pg, :host, %i[refs_fixture pools 1 host])).to be(true)

      expect(bindings.destinations_for(:pg)).to eq(host: [%i[refs_fixture pools 1 host]])
    end

    it 'ignores duplicate registrations' do
      path = %i[refs_fixture credentials username]
      bindings.register_ref(:rabbitmq, :username, path)

      expect(bindings.register_ref(:rabbitmq, :username, path)).to be(true)
      expect(bindings.destinations_for(:rabbitmq)).to eq(username: [path])
    end

    it 'rejects non-array or empty paths' do
      expect(bindings.register_ref(:rabbitmq, :username, 'not/a/path')).to be(false)
      expect(bindings.register_ref(:rabbitmq, :username, [])).to be(false)
      expect(bindings.destinations_for(:rabbitmq)).to be_empty
    end

    it 'moves a path reassigned to a different lease key' do
      path = %i[refs_fixture credentials username]
      bindings.register_ref(:rabbitmq, :username, path)
      bindings.register_ref(:pg, :user, path)

      expect(bindings.destinations_for(:rabbitmq)).to be_empty
      expect(bindings.destinations_for(:pg)).to eq(user: [path])
    end
  end

  describe '.publish' do
    before do
      bindings.register_ref(:rabbitmq, :username, %i[refs_fixture credentials username])
      bindings.register_ref(:rabbitmq, :password, %i[refs_fixture credentials password])
    end

    it 'writes the full credential pair to every destination' do
      expect(bindings.publish(name: :rabbitmq, data: { username: 'new-user', password: 'new-pass' })).to eq(2)

      creds = Legion::Settings[:refs_fixture][:credentials]
      expect(creds).to eq(username: 'new-user', password: 'new-pass')
    end

    it 'reads string-keyed data for symbol destinations' do
      bindings.publish(name: :rabbitmq, data: { 'username' => 'str-user', 'password' => 'str-pass' })

      creds = Legion::Settings[:refs_fixture][:credentials]
      expect(creds).to eq(username: 'str-user', password: 'str-pass')
    end

    it 'raises without writing when a referenced key is missing from the data' do
      expect { bindings.publish(name: :rabbitmq, data: { username: 'only-user' }) }
        .to raise_error(ArgumentError, /password/)

      expect(Legion::Settings[:refs_fixture][:credentials]).to eq(username: 'old-user', password: 'old-pass')
    end

    it 'returns zero for a lease with no destinations' do
      expect(bindings.publish(name: :unregistered, data: { username: 'x' })).to eq(0)
    end
  end

  describe '.values_at' do
    it 'reads the current settings values at the registered destinations' do
      bindings.register_ref(:rabbitmq, :username, %i[refs_fixture credentials username])
      bindings.register_ref(:rabbitmq, :password, %i[refs_fixture credentials password])

      expect(bindings.values_at(:rabbitmq)).to eq(username: 'old-user', password: 'old-pass')
    end
  end

  describe '.update_settings_refs' do
    let(:settings) do
      { db: { conn: { username: 'lease://pg#username', password: 'lease://pg#password' } } }
    end
    let(:reader) do
      lambda do |name:, key:|
        { pg: { username: 'pg-user', password: 'pg-pass' } }[name.to_sym]&.[](key.to_sym)
      end
    end

    def proposal_for(settings, reader)
      conn = settings[:db][:conn]
      {
        paths:       [%i[db conn username], %i[db conn password]],
        assignments: [
          { container: conn, key: :username, value: reader.call(name: :pg, key: :username) },
          { container: conn, key: :password, value: reader.call(name: :pg, key: :password) }
        ],
        references:  [
          { name: 'pg', key: 'username', path: %i[db conn username], binding: { value: nil } },
          { name: 'pg', key: 'password', path: %i[db conn password], binding: { value: nil } }
        ]
      }
    end

    it 'replaces destination bindings and publishes resolved values atomically' do
      published = []
      bindings.update_settings_refs(settings: settings, reader: reader, publish: ->(proposal) { published << proposal }) do |reader|
        proposal_for(settings, reader)
      end

      expect(settings[:db][:conn]).to eq(username: 'pg-user', password: 'pg-pass')
      expect(bindings.destinations_for(:pg)).to eq(
        username: [%i[db conn username]],
        password: [%i[db conn password]]
      )
      expect(published.length).to eq(1)
    end

    it 'subsequent publishes track values through the binding records' do
      bindings.update_settings_refs(settings: settings, reader: reader) do |reader|
        proposal_for(settings, reader)
      end

      bindings.publish(name: :pg, data: { username: 'rotated-user', password: 'rotated-pass' })

      expect(settings[:db][:conn]).to eq(username: 'rotated-user', password: 'rotated-pass')
    end

    it 'requires a preparation block' do
      expect { bindings.update_settings_refs(settings: settings, reader: reader) }
        .to raise_error(ArgumentError, /block/)
    end

    it 'rejects an invalid typed path without mutating state' do
      expect do
        bindings.update_settings_refs(settings: settings, reader: reader) do |reader|
          proposal = proposal_for(settings, reader)
          proposal[:paths] = [['not-a-symbol']]
          proposal
        end
      end.to raise_error(ArgumentError, /path/)
      expect(settings[:db][:conn][:username]).to eq('lease://pg#username')
      expect(bindings.destinations_for(:pg)).to be_empty
    end

    it 'rejects an unwritable reference destination' do
      expect do
        bindings.update_settings_refs(settings: settings, reader: reader) do |reader|
          proposal = proposal_for(settings, reader)
          proposal[:paths] << %i[db conn missing]
          proposal[:references][0] = { name: 'pg', key: 'username', path: %i[db conn missing], binding: { value: nil } }
          proposal
        end
      end.to raise_error(ArgumentError, /Unwritable/)
      expect(settings[:db][:conn][:username]).to eq('lease://pg#username')
    end

    it 'rolls back assignments and bindings when publication fails' do
      expect do
        bindings.update_settings_refs(settings: settings, reader: reader,
                                      publish: ->(_proposal) { raise 'publication rejected' }) do |reader|
          proposal_for(settings, reader)
        end
      end.to raise_error(RuntimeError, 'publication rejected')

      expect(settings[:db][:conn]).to eq(username: 'lease://pg#username', password: 'lease://pg#password')
      expect(bindings.destinations_for(:pg)).to be_empty
    end
  end

  describe '.reset!' do
    it 'clears the registry' do
      bindings.register_ref(:rabbitmq, :username, %i[refs_fixture credentials username])

      bindings.reset!

      expect(bindings.destinations_for(:rabbitmq)).to be_empty
      expect(bindings.registered?(:rabbitmq)).to be(false)
    end
  end
end
