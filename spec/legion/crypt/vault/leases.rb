# frozen_string_literal: true

require 'spec_helper'
require 'legion/crypt/vault/leases'

# A minimal host that mixes in the Leases module, standing in for a Vault::Session.
# The module is mixed into its host (the Session) and calls host-provided methods
# (logical_read, sys_renew, sys_revoke, consumer_publish_entitled?, monotonic_now,
# lifecycle_current?, handle_exception, log); this host supplies those plus the
# lease-state ivars the module operates on.
class LeasesModuleHost
  include Legion::Crypt::Vault::Leases
  include Legion::Logging::Helper

  attr_reader :logical, :sys

  def logical_read(path:, **)
    logical.read(path: path, **)
  end

  def sys_renew(lease_id:, **)
    sys.renew(lease_id: lease_id, **)
  end

  def sys_revoke(lease_id:, **)
    sys.revoke(lease_id: lease_id, **)
  end

  attr_writer :consumer_publish_entitled

  def initialize(logical:, sys:, lease_defs: {})
    @logical = logical
    @sys = sys
    @consumer_publish_entitled = true
    @lease_defs = lease_defs
    @effective_defs = lease_defs.dup
    @active_leases = {}
    @owned_leases = {}
    @pending = {}
    @lease_cache = {}
    @bootstrap_leases = {}
    @consumer_on_data = {}
    @lease_locks = {}
    @installations = {}.compare_by_identity
    @generation = 0
    @stopped = false
    @state_mutex = Mutex.new
    @wake = ConditionVariable.new
  end

  def monotonic_now = ::Process.clock_gettime(::Process::CLOCK_MONOTONIC)
  def lifecycle_current?(*, **) = !@stopped
  def consumer_publish_entitled? = @consumer_publish_entitled
end

RSpec.describe Legion::Crypt::Vault::Leases do
  let(:logical) { double('Vault logical') }
  let(:sys) { double('Vault sys') }
  let(:lease_defs) do
    { postgresql: { path: 'postgresql/creds/node' }, rabbitmq: { path: 'rabbitmq/creds/node' } }
  end
  let(:leases) { LeasesModuleHost.new(logical: logical, sys: sys, lease_defs: lease_defs) }
  let(:lease_response) do
    double('Secret', data: { username: 'db_user', password: 'db_pass' }, lease_id: 'lease-1',
           lease_duration: 3600, renewable?: true)
  end
  let(:rabbit_response) do
    double('Secret', data: { username: 'mq_user', password: 'mq_pass' }, lease_id: 'rabbit-lease',
           lease_duration: 3600, renewable?: true)
  end

  def stub_reads
    allow(logical).to receive(:read) do |path:|
      case path
      when 'postgresql/creds/node' then lease_response
      when 'rabbitmq/creds/node' then rabbit_response
      end
    end
    allow(sys).to receive(:renew)
    allow(sys).to receive(:revoke)
  end

  describe '#acquire_initial_leases' do
    it 'acquires each defined lease and exposes its data' do
      stub_reads

      leases.acquire_initial_leases(definitions: lease_defs)

      expect(leases.active_leases.keys).to contain_exactly(:postgresql, :rabbitmq)
      expect(leases.lease_data(:postgresql)).to eq(username: 'db_user', password: 'db_pass')
      expect(leases.fetch(:postgresql, :username)).to eq('db_user')
      expect(leases.fetched_count).to eq(2)
    end

    it 'returns nil data for a lease that was not acquired' do
      leases.acquire_initial_leases(definitions: {})
      expect(leases.lease_data(:missing)).to be_nil
      expect(leases.fetch(:missing, :username)).to be_nil
    end

    it 'schedules a bounded retry when a lease read fails' do
      allow(logical).to receive(:read).and_raise(Legion::Crypt::Vault::HTTPServerError.new(code: 503))

      leases.acquire_initial_leases(definitions: { postgresql: { path: 'postgresql/creds/node' } })

      expect(leases.lease_data(:postgresql)).to be_nil
      expect(leases.instance_variable_get(:@pending).key?(:postgresql)).to be(true)
    end
  end

  describe '#reissue_lease' do
    before do
      stub_reads
      leases.acquire_initial_leases(definitions: lease_defs)
      allow(leases).to receive(:trigger_reconnect).and_return(true)
    end

    it 're-fetches the lease and switches the consumer, exposing the new credential' do
      rotated = double('Secret', data: { username: 'db_user_2', password: 'db_pass_2' }, lease_id: 'lease-2',
                       lease_duration: 3600, renewable?: true)
      allow(logical).to receive(:read).with(path: 'postgresql/creds/node').and_return(rotated)

      expect(leases.reissue_lease(:postgresql)).to be(true)
      expect(leases.fetch(:postgresql, :username)).to eq('db_user_2')
    end

    it 'returns false for an unknown lease name' do
      expect(leases.reissue_lease(:missing)).to be(false)
    end
  end

  describe '#renew_lease' do
    before do
      stub_reads
      leases.acquire_initial_leases(definitions: lease_defs)
    end

    it 'renews the lease and records the extended TTL' do
      lease = leases.active_leases[:postgresql]
      renewed = double('Secret', data: nil, lease_id: 'lease-1', lease_duration: 7200, renewable?: true)
      allow(sys).to receive(:renew).with(lease_id: 'lease-1').and_return(renewed)

      expect(leases.renew_lease(:postgresql, lease)).to be(true)
      expect(sys).to have_received(:renew).with(lease_id: 'lease-1')
      expect(leases.active_leases[:postgresql][:lease_duration]).to eq(7200)
    end

    it 'records the extended TTL when the maintenance pass renews with a dup lease record' do
      leases.instance_variable_get(:@active_leases)[:postgresql][:expires_at] = Time.now + 1
      renewed = double('Secret', data: nil, lease_id: 'lease-1', lease_duration: 7200, renewable?: true)
      allow(sys).to receive(:renew).with(lease_id: 'lease-1').and_return(renewed)

      leases.maintain_leases

      expect(leases.active_leases[:postgresql][:lease_duration]).to eq(7200)
      expect(leases.active_leases[:postgresql][:expires_at]).to be > Time.now + 7000
    end

    it 'restores the successor credential when entitlement is lost between the check and the publish' do
      rotated_a = double('Secret', data: { username: 'a_user', password: 'a_pass' }, lease_id: 'lease-1', lease_duration: 7200, renewable?: true)
      allow(sys).to receive(:renew).with(lease_id: 'lease-1').and_return(rotated_a)
      candidate = double('candidate session')
      allow(candidate).to receive(:lease_state).with(:postgresql).and_return(:switched)
      allow(candidate).to receive(:lease_data).with(:postgresql).and_return(username: 'b_user', password: 'b_pass')
      allow(Legion::Crypt::Vault).to receive(:candidate_session).and_return(candidate)
      allow(leases).to receive(:consumer_publish_entitled?).and_return(true, false)
      allow(leases).to receive(:trigger_reconnect).and_return(true)
      published = []
      allow(Legion::Crypt::Vault::ReferenceBindings).to receive(:publish) do |name:, data:|
        published << [name, data]
      end

      leases.renew_lease(:postgresql, leases.active_leases[:postgresql].dup)

      expect(published.last).to eq([:postgresql, { username: 'b_user', password: 'b_pass' }])
    end

    it 'reissues a lease Vault will not renew' do
      lease = leases.active_leases[:postgresql]
      allow(sys).to receive(:renew).and_raise(Legion::Crypt::Vault::HTTPClientError.new(code: 403))
      rotated = double('Secret', data: { username: 'new_user', password: 'new_pass' }, lease_id: 'lease-2',
                       lease_duration: 3600, renewable?: true)
      allow(logical).to receive(:read).with(path: 'postgresql/creds/node').and_return(rotated)
      allow(leases).to receive(:trigger_reconnect).and_return(true)

      expect(leases.renew_lease(:postgresql, lease)).to be(true)
      expect(leases.fetch(:postgresql, :username)).to eq('new_user')
    end
  end

  describe 'superseded-session behavior' do
    before do
      stub_reads
      leases.acquire_initial_leases(definitions: lease_defs)
    end

    it 'drops a pending switch retry without publishing from a superseded session' do
      leases.instance_variable_get(:@pending)[:postgresql] = { path: 'postgresql/creds/node', operation: :switch, next_attempt_at: 0 }
      leases.consumer_publish_entitled = false

      expect(leases.reverify_switch(name: :postgresql)).to be_nil
      expect(leases.instance_variable_get(:@pending).key?(:postgresql)).to be(false)
    end

    it 'keeps the in-use lease ownership live when a superseded session reissues record-only' do
      leases.consumer_publish_entitled = false
      reissued = double('Secret', data: { username: 'db_user_2', password: 'db_pass_2' }, lease_id: 'lease-2',
                        lease_duration: 3600, renewable?: true)
      allow(logical).to receive(:read).with(path: 'postgresql/creds/node').and_return(reissued)
      old_ownership = leases.active_leases[:postgresql][:ownership]

      expect(Legion::Crypt::Vault::ReferenceBindings).not_to receive(:publish)
      expect(leases.reissue_lease(:postgresql)).to be(false)

      expect(leases.active_leases[:postgresql][:lease_id]).to eq('lease-2')
      expect(leases.instance_variable_get(:@owned_leases)[old_ownership][:retired]).to be_falsy
    end
  end

  describe 'revocation' do
    before do
      stub_reads
      leases.acquire_initial_leases(definitions: lease_defs)
    end

    def retire!(name)
      ownership = leases.active_leases[name][:ownership]
      leases.instance_variable_get(:@owned_leases)[ownership][:retired] = true
      ownership
    end

    it 'revokes a retired owned lease' do
      ownership = retire!(:postgresql)
      expect(sys).to receive(:revoke).with(lease_id: 'lease-1')

      expect(leases.revoke_owned_lease(key: ownership)).to eq(:revoked)
    end

    it 'treats a 403 revocation as terminal and records it' do
      ownership = retire!(:postgresql)
      allow(sys).to receive(:revoke).and_raise(Legion::Crypt::Vault::HTTPClientError.new(code: 403))

      expect(leases.revoke_owned_lease(key: ownership)).to eq(:terminal)
    end

    it 'does not revoke a lease that is not retired' do
      ownership = leases.active_leases[:postgresql][:ownership]
      expect(leases.revoke_owned_lease(key: ownership)).to be_nil
    end
  end
end
