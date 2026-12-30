# frozen_string_literal: true

module RedmineAuthOidc
  # Discovery document and signing keys of the identity provider, cached in
  # process memory.
  class Provider
    CACHE_TTL = 3600
    # Lower bound between two forced reloads of the signing keys
    MIN_REFRESH_INTERVAL = 30
    REQUIRED_ENDPOINTS = %w(authorization_endpoint token_endpoint jwks_uri).freeze

    @cache = {}
    @mutex = Mutex.new

    class << self
      def for(issuer)
        @mutex.synchronize do
          provider = @cache[issuer]
          provider = @cache[issuer] = new(issuer) if provider.nil? || provider.expired?
          provider
        end
      end

      def clear_cache
        @mutex.synchronize {@cache.clear}
      end
    end

    attr_reader :issuer

    def initialize(issuer)
      @issuer = issuer
      @created_at = monotonic_time
    end

    def expired?
      monotonic_time - @created_at > CACHE_TTL
    end

    def metadata
      @metadata ||= discover
    end

    def [](key)
      metadata[key.to_s]
    end

    def jwks(refresh: false)
      if @jwks.nil? || (refresh && monotonic_time - @jwks_loaded_at >= MIN_REFRESH_INTERVAL)
        keys = Http.get_json(metadata['jwks_uri'])['keys']
        raise Error, 'the JWKS document has no keys' unless keys.is_a?(Array)

        @jwks_loaded_at = monotonic_time
        @jwks = keys.grep(Hash)
      end
      @jwks
    end

    private

    def discover
      raise Error, 'the issuer must be an https URL' unless Http.secure_url?(issuer)

      doc = Http.get_json("#{issuer.chomp('/')}/.well-known/openid-configuration")
      unless doc['issuer'] == issuer
        raise Error, "issuer mismatch: discovery says #{doc['issuer'].to_s.inspect}, configured #{issuer.inspect}"
      end

      REQUIRED_ENDPOINTS.each do |name|
        raise Error, "discovery: #{name} is missing or not https" unless Http.secure_url?(doc[name])
      end
      if doc['userinfo_endpoint'] && !Http.secure_url?(doc['userinfo_endpoint'])
        raise Error, 'discovery: userinfo_endpoint is not https'
      end

      doc
    end

    def monotonic_time
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
