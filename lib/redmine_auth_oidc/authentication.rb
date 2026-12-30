# frozen_string_literal: true

module RedmineAuthOidc
  # Exchanges an authorization code for a validated set of claims
  class Authentication
    def initialize(code, flow)
      @code = code
      @flow = flow
      @provider = Provider.for(Settings.issuer)
    end

    # The validated token as received, after claims
    attr_reader :id_token

    # Claims of the validated ID token
    def claims
      @claims ||= begin
        tokens = request_tokens
        @access_token = tokens['access_token']
        IdToken.new(@provider, client_id: Settings.client_id, nonce: @flow['nonce']).
          verify(tokens['id_token']).
          tap {|claims| check_hosted_domain(claims)}.
          tap {@id_token = tokens['id_token']}
      end
    end

    # Claims of the ID token completed by the ones of the UserInfo endpoint.
    # Only needed to link or create an account.
    def profile
      @profile ||= userinfo.merge(claims)
    end

    private

    # Only the signed ID token is trusted for this, not the UserInfo response
    def check_hosted_domain(claims)
      domains = Settings.allowed_hosted_domains
      return if domains.empty? || domains.include?(claims['hd'].to_s.downcase)

      raise LoginError.new(:error_oidc_domain, "hosted domain #{claims['hd'].inspect} is not allowed")
    end

    def request_tokens
      form = {
        'grant_type' => 'authorization_code',
        'code' => @code,
        'redirect_uri' => Settings.redirect_uri,
        'code_verifier' => @flow['verifier']
      }
      headers = {}
      secret = Settings.client_secret
      if secret.blank?
        form['client_id'] = Settings.client_id
      elsif post_authentication?
        form['client_id'] = Settings.client_id
        form['client_secret'] = secret
      else
        # RFC 6749 section 2.3.1: both parts are form encoded first
        credentials = [Settings.client_id, secret].map {|v| URI.encode_www_form_component(v)}.join(':')
        headers['Authorization'] = "Basic #{[credentials].pack('m0')}"
      end
      tokens = Http.post_form(@provider['token_endpoint'], form, headers)
      raise Error, 'the token response has no id_token' unless tokens['id_token'].is_a?(String)

      tokens
    end

    # client_secret_basic is the default of the specification
    def post_authentication?
      methods = Array(@provider['token_endpoint_auth_methods_supported'])
      methods.include?('client_secret_post') && !methods.include?('client_secret_basic')
    end

    def userinfo
      url = @provider['userinfo_endpoint']
      return {} if url.blank? || @access_token.blank?

      info = fetch_userinfo(url)
      return {} unless info
      raise Error, 'the UserInfo response is about another subject' unless info['sub'] == claims['sub']

      info
    end

    # A failing UserInfo endpoint only leaves claims missing, which makes the
    # linking or creation fail if it needed them.
    def fetch_userinfo(url)
      Http.get_json(url, 'Authorization' => "Bearer #{@access_token}")
    rescue Error => e
      RedmineAuthOidc.logger.warn("redmine_auth_oidc: UserInfo request failed: #{e.message}")
      nil
    end
  end
end
