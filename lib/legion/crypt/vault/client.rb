# frozen_string_literal: true

require 'faraday'
require 'legion/json'
require 'openssl'
require 'uri'

module Legion
  module Crypt
    module Vault
      class HTTPError < StandardError
        attr_reader :code, :errors, :address

        def initialize(code:, errors: [], address: nil, **)
          @code = Integer(code)
          @errors = Array(errors)
          @address = address
          super("Vault HTTP #{@code}#{": #{@errors.join('; ')}" unless @errors.empty?}")
        end
      end

      class HTTPClientError < HTTPError; end
      class HTTPServerError < HTTPError; end

      # Vault HTTP wrapper — a module mixed into its token-bearing host
      # (Vault::Session). It holds NO token state: each request takes its token
      # from `opts[:token]` when present, otherwise from the host's `token`
      # (the session is the token's single home). The host supplies the
      # connection configuration via vault_client_configure and may supply a
      # lifecycle guard (`destroyed?`) that refuses requests after shutdown.
      module Client
        def vault_client_configure(address:, namespace: nil, timeout: 5, tls: {})
          @address = validate_address(address: address)
          @timeout = validate_timeout(timeout: timeout)
          @namespace = namespace
          @ssl_verify = tls[:verify] != false && tls[:verify].to_s != 'none'
          @ca = tls[:ca]
          @cert = tls[:cert]
          @key = tls[:key]
          @connection = nil
          @vault_connection_mutex = Mutex.new
          self
        end

        attr_reader :address, :namespace, :timeout

        def logical
          @logical ||= Logical.new(host: self)
        end

        def sys
          @sys ||= Sys.new(host: self)
        end

        def kv(mount:, **)
          KV.new(host: self, mount: mount)
        end

        def put(path:, body:, headers: {}, **)
          request(method: :put, path: path, body: body, headers: headers, **) || {}
        end

        # --- named operations (what sessions and the facade call) ---
        # Each is a real implementation against the wire; the endpoint accessors
        # below (logical/sys/kv) remain the documented vault_client surface.

        # Renew this host's own token. Returns the Secret; `.auth` is the new
        # grant (same token, extended TTL).
        def renew_own_token(**)
          Secret.decode(data: put(path: 'auth/token/renew-self', body: {}, **))
        end

        # Revoke this host's own token.
        def revoke_own_token(**)
          put(path: 'auth/token/revoke-self', body: {}, **)
          true
        end

        # Raw lookup-self data: `ttl`, `renewable`, `explicit_max_ttl` (0 when the
        # token has no explicit maximum). Takes its token from `opts[:token]` —
        # the host may not have one installed yet.
        def token_lookup(token: nil, **)
          request(method: :get, path: 'auth/token/lookup-self', nil_on_not_found: true, token: token, **)
        end

        # sys/health: initialized and healthy. Standby codes (429 standby, 472 DR
        # secondary, 473 performance standby) mean healthy-but-not-active: true.
        def health_initialized?(**)
          data = request(method: :get, path: 'sys/health', **)
          data.is_a?(Hash) && data[:initialized] == true
        rescue Legion::Crypt::Vault::HTTPError => e
          return true if [429, 472, 473].include?(e.code)

          raise
        end

        # Mounted secrets/auth engines, keyed by mount name.
        def mounts(**)
          request(method: :get, path: 'sys/mounts', **).fetch(:data)
        end

        # Max TTL (seconds) an attached policy imposes, or nil when the policy is
        # uncapped or unreadable (tokens without sys read capability are common —
        # 403/404 are expected outcomes of this best-effort probe, not errors).
        def policy_max_ttl(name)
          data = request(method: :get, path: "sys/policies/acl/#{name}")
          ns = data.is_a?(Hash) ? data[:max_ttl].to_i : 0
          ns.positive? ? ns / 1_000_000_000 : nil
        rescue Legion::Crypt::Vault::HTTPClientError => e
          raise if e.code != 403 && e.code != 404

          nil
        rescue StandardError => e
          handle_exception(e, level: :warn, operation: 'crypt.vault_client.policy_max_ttl')
          nil
        end

        # --- endpoint accessors (documented vault_client surface) ---

        def request(method:, path:, body: nil, headers: {}, nil_on_not_found: false, **opts)
          raise IOError, 'Vault session has been shut down' if respond_to?(:destroyed?) && destroyed?

          request_token = opts.fetch(:token) { host_token }
          connection, request_headers, address = @vault_connection_mutex.synchronize do
            [@connection ||= build_connection, vault_headers(headers: headers, token: request_token), @address]
          end
          payload = body.is_a?(String) || body.nil? ? body : Legion::JSON.dump(body)
          response = connection.run_request(method, request_path(path: path), payload, request_headers)
          return nil if nil_on_not_found && response.status == 404

          decode_response(response: response, address: address)
        end

        def vault_client_shutdown
          @vault_connection_mutex.synchronize do
            previous = @connection
            @connection = nil
            previous&.close
          end
          nil
        end

        class Logical
          def initialize(host:, **)
            @host = host
          end

          def read(path:, **)
            Secret.decode(data: @host.request(method: :get, path: path, nil_on_not_found: true, **))
          end

          def write(path:, data:, **)
            Secret.decode(data: @host.put(path: path, body: data, **))
          end

          def delete(path:, **)
            @host.request(method: :delete, path: path, **)
            true
          end
        end

        class Sys
          class HealthStatus
            def initialize(data:, **)
              @initialized = data[:initialized]
            end

            def initialized?
              @initialized == true
            end
          end

          def initialize(host:, **)
            @host = host
          end

          def health_status
            HealthStatus.new(data: @host.request(method: :get, path: 'sys/health'))
          end

          def mounts
            @host.request(method: :get, path: 'sys/mounts').fetch(:data)
          end

          def renew(lease_id:, **)
            Secret.decode(data: @host.put(path: 'sys/leases/renew', body: { lease_id: lease_id }, **))
          end

          def revoke(lease_id:, **)
            @host.put(path: 'sys/leases/revoke', body: { lease_id: lease_id }, **)
            true
          end
        end

        class KV
          def initialize(host:, mount:, **)
            @host = host
            mount = mount.to_s
            first = mount.index(%r{[^/]})
            @mount = first ? mount[first..mount.rindex(%r{[^/]})] : ''
          end

          def read(path:, **)
            response = @host.request(method: :get, path: "#{@mount}/data/#{path}", nil_on_not_found: true, **)
            return nil if response.nil?

            Secret.decode(data: response.merge(data: response.dig(:data, :data)))
          end

          def write(path:, data:, **)
            Secret.decode(data: @host.put(path: "#{@mount}/data/#{path}", body: { data: data }, **))
          end

          def read_metadata(path:, **)
            Secret.decode(data: @host.request(method: :get, path: "#{@mount}/metadata/#{path}", nil_on_not_found: true, **))
          end
        end

        class Secret
          attr_reader :data, :auth, :lease_id, :lease_duration

          def self.decode(data:, **)
            return nil if data.nil? || data.empty?

            new(data: data)
          end

          def initialize(data:, **)
            @data = data[:data]
            @auth = Auth.new(data: data[:auth]) unless data[:auth].nil?
            @lease_id = data[:lease_id]
            @lease_duration = data[:lease_duration]
            @renewable = data[:renewable]
          end

          def renewable?
            @renewable == true
          end

          def inspect
            "#<#{self.class}>"
          end
        end

        class Auth
          attr_reader :client_token, :accessor, :policies, :token_policies, :metadata,
                      :lease_duration, :entity_id, :token_type, :orphan, :num_uses

          def initialize(data:, **)
            @client_token = data[:client_token]
            @accessor = data[:accessor]
            @policies = data[:policies]
            @token_policies = data[:token_policies]
            @metadata = data[:metadata]
            @lease_duration = data[:lease_duration]
            @renewable = data[:renewable]
            @entity_id = data[:entity_id]
            @token_type = data[:token_type]
            @orphan = data[:orphan]
            @num_uses = data[:num_uses]
          end

          def renewable?
            @renewable == true
          end

          def inspect
            "#<#{self.class}>"
          end
        end

        private

        def host_token
          respond_to?(:token) ? token : nil
        end

        def validate_address(address:, **)
          uri = URI.parse(address.to_s)
          unless uri.is_a?(URI::HTTP) && uri.host && !uri.userinfo && !uri.query && !uri.fragment
            raise ArgumentError, 'Vault address must be an HTTP(S) URL without credentials, query, or fragment'
          end

          uri.to_s.freeze
        rescue URI::InvalidURIError
          raise ArgumentError, 'Vault address must be a valid HTTP(S) URL'
        end

        def validate_timeout(timeout:, **)
          seconds = Float(timeout)
          raise ArgumentError, 'Vault timeout must be positive and finite' unless seconds.positive? && seconds.finite?

          seconds
        end

        def vault_headers(headers:, token:, **)
          result = Faraday::Utils::Headers.new('Accept' => 'application/json', 'Content-Type' => 'application/json')
          result.update(headers)
          result.delete('X-Vault-Token')
          result.delete('X-Vault-Namespace')
          result['X-Vault-Token'] = token unless token.nil?
          result['X-Vault-Namespace'] = @namespace unless @namespace.nil?
          result
        end

        def request_path(path:, **)
          relative = path.to_s.sub(%r{\A/v1(?:/|\z)}, '').sub(%r{\A/+}, '')
          encoded = relative.split('/', -1).map do |segment|
            if ['.', '..'].include?(segment)
              segment.gsub('.', '%2E')
            else
              URI.encode_www_form_component(segment).gsub('+', '%20')
            end
          end
          "/v1/#{encoded.join('/')}"
        end

        def build_connection
          Faraday.new(url: @address, ssl: tls_options) do |connection|
            connection.options.timeout = @timeout
            connection.options.open_timeout = @timeout
            connection.options.read_timeout = @timeout
            connection.options.write_timeout = @timeout
            connection.adapter :net_http
          end
        end

        def tls_options
          options = { verify: @ssl_verify != false && @ssl_verify.to_s != 'none' }
          if @ca
            if @ca.include?('-----BEGIN')
              store = OpenSSL::X509::Store.new
              certificates = @ca.scan(/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m)
              raise ArgumentError, 'Vault CA PEM contains no certificates' if certificates.empty?

              certificates.each { |certificate| store.add_cert(OpenSSL::X509::Certificate.new(certificate)) }
              options[:cert_store] = store
            else
              options[:ca_file] = @ca
            end
          end
          options[:client_cert] = tls_certificate(certificate: @cert) if @cert
          options[:client_key] = tls_key(key: @key) if @key
          options
        end

        def tls_certificate(certificate:, **)
          return certificate if certificate.is_a?(OpenSSL::X509::Certificate)

          pem = certificate.include?('-----BEGIN') ? certificate : File.read(certificate)
          certificates = pem.scan(/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m)
          return OpenSSL::X509::Certificate.new(pem) if certificates.length < 2

          certificates.map { |entry| OpenSSL::X509::Certificate.new(entry) }
        end

        def tls_key(key:, **)
          return key if key.is_a?(OpenSSL::PKey::PKey)

          OpenSSL::PKey.read(key.include?('-----BEGIN') ? key : File.read(key))
        end

        def decode_response(response:, address:, **)
          status = response.status
          unless (200..299).cover?(status)
            error_class = if (400..499).cover?(status)
                            Legion::Crypt::Vault::HTTPClientError
                          elsif (500..599).cover?(status)
                            Legion::Crypt::Vault::HTTPServerError
                          else
                            Legion::Crypt::Vault::HTTPError
                          end
            begin
              decoded = response.body.nil? || response.body.empty? ? {} : Legion::JSON.load(response.body)
            rescue Legion::JSON::ParseError
              raise error_class.new(code: status, errors: [response.body.to_s], address: address)
            end
            errors = decoded.is_a?(Hash) ? decoded[:errors] : [response.body.to_s]
            raise error_class.new(code: status, errors: errors, address: address)
          end
          return nil if status == 204 || response.body.nil? || response.body.empty?

          Legion::JSON.load(response.body)
        end
      end
    end
  end
end
