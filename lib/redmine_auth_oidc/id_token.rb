# frozen_string_literal: true

require 'jwt'

module RedmineAuthOidc
  # Validation of an ID token (OpenID Connect Core 1.0, section 3.1.3.7)
  class IdToken
    # Google documents both forms of its issuer. The configured one is used
    # afterwards, so that an account stays the same identity.
    ISSUER_ALIASES = {'https://accounts.google.com' => 'accounts.google.com'}.freeze

    # Asymmetric algorithms only: "none" and HMAC are never accepted.
    ALGORITHMS = {
      'RS256' => 'RSA', 'RS384' => 'RSA', 'RS512' => 'RSA',
      'PS256' => 'RSA', 'PS384' => 'RSA', 'PS512' => 'RSA',
      'ES256' => 'EC', 'ES384' => 'EC', 'ES512' => 'EC'
    }.freeze
    LEEWAY = 60

    def initialize(provider, client_id:, nonce:)
      @provider = provider
      @client_id = client_id
      @nonce = nonce
    end

    # Returns the claims of the token or raises RedmineAuthOidc::Error
    def verify(token)
      claims = verify_signature(token.to_s)
      verify_claims(claims)
      claims.merge('iss' => @provider.issuer)
    end

    private

    def invalid(reason)
      raise Error, "invalid ID token: #{reason}"
    end

    def verify_signature(token)
      invalid('not a signed JWT') unless token.count('.') == 2

      header = JWT::EncodedToken.new(token).header
      invalid('not a signed JWT') unless header.is_a?(Hash)
      alg = header['alg']
      invalid("algorithm #{alg.to_s.inspect} is not allowed") unless ALGORITHMS.key?(alg)
      invalid('unsupported critical header') if header.key?('crit')

      # The keys are reloaded once when none of the cached ones fits, which
      # covers key rotation at the provider.
      claims =
        decode_with(@provider.jwks, token, header) ||
        decode_with(@provider.jwks(refresh: true), token, header)
      invalid('signature cannot be verified with the keys of the provider') unless claims

      claims
    rescue JWT::DecodeError => e
      invalid(e.class.name)
    end

    def decode_with(keys, token, header)
      candidates(keys, header).each do |jwk|
        key = JWT::JWK.import(jwk).verify_key
        payload, = JWT.decode(token, key, true,
                              algorithms: [header['alg']],
                              verify_expiration: false, verify_not_before: false)
        return payload
      rescue JWT::VerificationError, JWT::JWKError, OpenSSL::PKey::PKeyError
        next
      end
      nil
    end

    def candidates(keys, header)
      keys.select do |jwk|
        jwk['kty'] == ALGORITHMS[header['alg']] &&
          (jwk['use'].nil? || jwk['use'] == 'sig') &&
          (jwk['alg'].nil? || jwk['alg'] == header['alg']) &&
          (header['kid'].nil? || jwk['kid'] == header['kid'])
      end
    end

    def verify_claims(claims)
      invalid('payload is not an object') unless claims.is_a?(Hash)
      issuers = [@provider.issuer, ISSUER_ALIASES[@provider.issuer]].compact
      invalid('wrong issuer') unless issuers.include?(claims['iss'])

      audience = Array(claims['aud'])
      invalid('wrong audience') unless audience.include?(@client_id)
      if (audience.size > 1 || claims.key?('azp')) && claims['azp'] != @client_id
        invalid('wrong authorized party')
      end

      now = Time.now.to_i
      invalid('expired or without exp') unless claims['exp'].is_a?(Numeric) && claims['exp'] > now - LEEWAY
      invalid('issued in the future or without iat') unless claims['iat'].is_a?(Numeric) && claims['iat'] <= now + LEEWAY
      if claims.key?('nbf') && !(claims['nbf'].is_a?(Numeric) && claims['nbf'] <= now + LEEWAY)
        invalid('not yet valid')
      end

      nonce = claims['nonce']
      invalid('wrong nonce') unless nonce.is_a?(String) && ActiveSupport::SecurityUtils.secure_compare(nonce, @nonce.to_s)

      sub = claims['sub']
      invalid('missing sub') unless sub.is_a?(String) && sub.present? && sub.length <= 255
    end
  end
end
