# frozen_string_literal: true

require 'legion/logging/helper'

module Legion
  module Crypt
    module Vault
      # Process-level registry of typed `lease://` settings destinations and atomic
      # settings publication. This is settings metadata, not lease state: it holds no
      # Vault tokens, clients, or issued leases. Sessions publish complete credential
      # pairs here; the settings resolver registers and rebinds destinations here.
      # Publication replaces a full pair for one lease in one guarded write, never
      # individual keys.
      module ReferenceBindings
        include Legion::Logging::Helper

        class << self
          # Registers a typed destination for one lease key. Symbols are Hash keys;
          # non-negative Integers are Array indexes. Duplicate registrations are ignored.
          def register_ref(name, key, path, **)
            return false unless path.is_a?(Array) && !path.empty?

            name = name.to_sym
            key = key.to_sym
            mutex.synchronize do
              @refs ||= {}
              @ref_bindings ||= {}
              @refs.delete_if do |registered_name, keys|
                keys.delete_if do |registered_key, destinations|
                  @ref_bindings.delete(path) if !(registered_name == name && registered_key == key) && destinations.delete(path)
                  destinations.empty?
                end
                keys.empty?
              end
              @refs[name] ||= {}
              destinations = (@refs[name][key] ||= [])
              destinations << path.dup.freeze unless destinations.include?(path)
            end
            true
          end

          # Destinations for one lease: { key => [path, ...] }.
          def destinations_for(name)
            mutex.synchronize { (@refs&.[](name.to_sym) || {}).transform_values(&:dup) }
          end

          def registered?(name)
            !destinations_for(name).empty?
          end

          # Current settings values at this lease's destinations: { key => value }.
          # Used as a restore source when no session holds the previous credentials.
          def values_at(name)
            mutex.synchronize do
              (@refs&.[](name.to_sym) || {}).each_with_object({}) do |(key, paths), result|
                next if paths.empty?

                value = setting_value(path: paths.first, settings: nil)
                result[key] = value unless value.nil?
              end
            end
          end

          # Publishes one lease's full credential data to every registered destination.
          # Returns the number of successful writes. Raises ArgumentError when a
          # referenced key is missing from the data.
          def publish(name:, data:, **)
            raise ArgumentError, "Lease #{name} publication requires a Hash of credential data" unless data.is_a?(Hash)

            refs = destinations_for(name)
            return 0 if refs.empty?

            # Validate the full pair before any write: publication replaces the
            # pair atomically, never individual keys.
            refs.each_key do |key|
              raise ArgumentError, "Lease #{name} omitted referenced key #{key}" unless data.key?(key) || data.key?(key.to_s)
            end

            count = 0
            refs.each do |key, paths|
              value = data.key?(key) ? data[key] : data[key.to_s]
              paths.each { |path| count += 1 if write_setting(path, value) }
            end
            count
          end

          # Resolver contract: replaces destination bindings and publishes resolved values
          # atomically. `reader` resolves lease values (`name:`, `key:`) for the proposal;
          # it is supplied by the caller because lease values live in the active session,
          # not here.
          def update_settings_refs(settings:, reader:, publish: nil)
            raise ArgumentError, 'Settings reference preparation requires a block' unless block_given?

            mutex.synchronize do
              @refs ||= {}
              @ref_bindings ||= {}
              proposal = yield(reader)
              apply_settings_proposal(settings: settings, proposal: proposal, publish: publish)
              proposal
            end
          end

          def reset!
            mutex.synchronize do
              @refs = {}
              @ref_bindings = {}
            end
          end

          private

          def mutex
            @mutex ||= Mutex.new
          end

          def apply_settings_proposal(settings:, proposal:, publish:)
            validate_settings_proposal!(settings: settings, proposal: proposal)
            references, bindings = settings_reference_registry(settings: settings, proposal: proposal)
            assignments = proposal[:assignments].map do |assignment|
              [assignment[:container], assignment[:key], assignment[:container][assignment[:key]], assignment[:value]]
            end
            binding_values = proposal[:references].map { |reference| [reference[:binding], reference[:binding][:value]] }
            previous_refs = @refs
            previous_bindings = @ref_bindings
            begin
              assignments.each { |container, key, _previous, value| container[key] = value }
              @refs = references
              @ref_bindings = bindings
              publish_settings_proposal(settings: settings, proposal: proposal, publish: publish)
            rescue StandardError
              @refs = previous_refs
              @ref_bindings = previous_bindings
              assignments.reverse_each { |container, key, previous, _value| container[key] = previous }
              binding_values.each { |binding, previous| binding[:value] = previous }
              raise
            end
          end

          def settings_reference_registry(settings:, proposal:)
            paths = proposal[:paths]
            references = @refs.each_with_object({}) do |(name, keys), result|
              remaining = keys.transform_values { |destinations| destinations.reject { |path| paths.include?(path) } }
              remaining.reject! { |_key, destinations| destinations.empty? }
              result[name] = remaining unless remaining.empty?
            end
            bindings = @ref_bindings.except(*paths)
            proposal[:references].each do |reference|
              name = reference[:name].to_sym
              key = reference[:key].to_sym
              path = reference[:path].dup.freeze
              references[name] ||= {}
              (references[name][key] ||= []) << path
              bindings[path] = { settings: settings, binding: reference[:binding] }
            end
            [references, bindings]
          end

          def publish_settings_proposal(settings:, proposal:, publish:)
            proposal[:references].each do |reference|
              target, key = setting_target(path: reference[:path], settings: settings)
              raise ArgumentError, 'Settings assignment removed a reference destination' unless target

              reference[:binding][:value] = target[key]
            end
            publish&.call(proposal)
            return unless defined?(Legion::Settings) && Legion::Settings.respond_to?(:loader) && Legion::Settings.loader&.settings.equal?(settings)

            proposal[:references].each { |reference| @ref_bindings[reference[:path]][:settings] = nil }
          end

          def validate_settings_proposal!(settings:, proposal:)
            raise ArgumentError, 'Settings root must be a Hash or Array' unless settings.is_a?(Hash) || settings.is_a?(Array)
            unless proposal.is_a?(Hash) && %i[paths assignments references].all? { |key| proposal[key].is_a?(Array) }
              raise ArgumentError, 'Invalid settings reference proposal'
            end

            proposal[:paths].each do |path|
              unless path.is_a?(Array) && !path.empty? && path.all? { |part| part.is_a?(Symbol) || (part.is_a?(Integer) && part >= 0) }
                raise ArgumentError, 'Invalid typed settings path'
              end
            end
            validate_settings_assignments!(assignments: proposal[:assignments])
            validate_settings_references!(settings: settings, paths: proposal[:paths], references: proposal[:references])
          end

          def validate_settings_assignments!(assignments:)
            destinations = {}
            assignments.each do |assignment|
              raise ArgumentError, 'Invalid settings assignment' unless assignment.is_a?(Hash) && assignment.key?(:value)

              container = assignment[:container]
              key = assignment[:key]
              raise ArgumentError, 'Unwritable settings assignment' unless valid_setting_key?(container: container, key: key) && !container.frozen?
              raise ArgumentError, 'Duplicate settings assignment' if destinations[[container.object_id, key]]

              destinations[[container.object_id, key]] = true
            end
          end

          def validate_settings_references!(settings:, paths:, references:)
            destinations = {}
            binding_ids = {}.compare_by_identity
            references.each do |reference|
              unless reference.is_a?(Hash) && paths.include?(reference[:path]) &&
                     [reference[:name], reference[:key]].all? { |value| value.is_a?(String) || value.is_a?(Symbol) }
                raise ArgumentError, 'Invalid settings reference'
              end

              target, key = setting_target(path: reference[:path], settings: settings)
              raise ArgumentError, 'Unwritable settings reference destination' unless target
              raise ArgumentError, 'Ambiguous settings reference destination' if destinations[[target.object_id, key]]

              binding = reference[:binding]
              unless binding.is_a?(Hash) && !binding.frozen? && binding.key?(:value) && !binding_ids[binding]
                raise ArgumentError, 'Settings references require distinct mutable binding records'
              end

              destinations[[target.object_id, key]] = true
              binding_ids[binding] = true
            end
          end

          def setting_target(path:, settings: nil)
            return unless path.is_a?(Array) && !path.empty?

            target = settings
            target ||= Legion::Settings.loader&.settings if defined?(Legion::Settings) && Legion::Settings.respond_to?(:loader)
            path.each_with_index do |segment, index|
              return nil unless valid_setting_key?(container: target, key: segment)
              return target.frozen? ? nil : [target, segment] if index == path.length - 1

              target = target[segment]
            end
          end

          def setting_value(path:, settings:)
            target, key = setting_target(path: path, settings: settings)
            return unless target

            target[key]
          end

          def valid_setting_key?(container:, key:)
            case container
            when Hash then key.is_a?(Symbol) && container.key?(key)
            when Array then key.is_a?(Integer) && key >= 0 && key < container.length
            end
          end

          def write_setting(path, value)
            record = mutex.synchronize { @ref_bindings&.[](path) }
            target, key = setting_target(path: path, settings: record&.dig(:settings))
            binding = record&.dig(:binding)
            return false unless target && !binding&.frozen?

            target[key] = value
            binding[:value] = value if binding
            true
          rescue StandardError => e
            handle_exception(e, level: :warn, operation: 'crypt.vault_reference_bindings.write_setting', path: path.inspect)
            false
          end
        end
      end
    end
  end
end
