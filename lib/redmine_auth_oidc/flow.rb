# frozen_string_literal: true

require 'securerandom'
require 'digest'

module RedmineAuthOidc
  # One authorization request and the data that binds its callback to the
  # browser session which started it.
  module Flow
    SESSION_KEY = :redmine_auth_oidc_flow
    LIFETIME = 600
    # The session lives in a cookie, so the size of back_url is limited
    MAX_BACK_URL_LENGTH = 2000

    class << self
      # Stores a new flow in the session and returns the authorization URL
      def start(session, mode:, user_id: nil, back_url: nil)
        provider = Provider.for(Settings.issuer)
        flow = {
          'state' => SecureRandom.urlsafe_base64(32),
          'nonce' => SecureRandom.urlsafe_base64(32),
          'verifier' => SecureRandom.urlsafe_base64(48),
          'mode' => mode,
          'user_id' => user_id,
          'back_url' => (back_url if back_url.to_s.length <= MAX_BACK_URL_LENGTH),
          'issuer' => provider.issuer,
          'at' => Time.now.to_i
        }
        url = authorization_url(provider, flow)
        session[SESSION_KEY] = flow
        url
      end

      # Returns the pending flow matching +state+, which can be used only once.
      # A wrong state leaves the pending flow untouched.
      def consume(session, state)
        flow = session[SESSION_KEY]
        return nil unless flow.is_a?(Hash) && state.is_a?(String) && state.present?

        flow = flow.stringify_keys
        return nil unless ActiveSupport::SecurityUtils.secure_compare(flow['state'].to_s, state)

        session.delete(SESSION_KEY)
        return nil if Time.now.to_i - flow['at'].to_i > LIFETIME
        return nil unless flow['issuer'] == Settings.issuer

        flow
      end

      def code_challenge(verifier)
        Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
      end

      private

      def authorization_url(provider, flow)
        uri = URI.parse(provider['authorization_endpoint'])
        query = URI.decode_www_form(uri.query.to_s)
        query += {
          'response_type' => 'code',
          'client_id' => Settings.client_id,
          'redirect_uri' => Settings.redirect_uri,
          'scope' => Settings.scopes,
          'state' => flow['state'],
          'nonce' => flow['nonce'],
          'code_challenge' => code_challenge(flow['verifier']),
          'code_challenge_method' => 'S256'
        }.to_a
        if flow['mode'] == 'sudo'
          query << ['prompt', 'login'] << ['max_age', '0']
        end
        # Only preselects the account at Google; the ID token is what is checked
        domains = Settings.allowed_hosted_domains
        query << ['hd', domains.first] if domains.one?
        uri.query = URI.encode_www_form(query)
        uri.to_s
      end
    end
  end
end
