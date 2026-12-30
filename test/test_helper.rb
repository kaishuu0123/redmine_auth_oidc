# frozen_string_literal: true

# __dir__ would resolve the symlink of a plugin directory, __FILE__ does not
require File.expand_path('../../../test/test_helper', File.dirname(File.expand_path(__FILE__)))

# Stands in for the identity provider: answers the HTTP requests of the plugin
# and signs real ID tokens.
class FakeProvider
  ISSUER = 'https://idp.example.test/realm'
  CLIENT_ID = 'redmine'
  CLIENT_SECRET = 's3cret:/+ value'

  module Transport
    def perform(uri, request)
      FakeProvider.current ? FakeProvider.current.handle(uri, request) : super
    end
  end
  RedmineAuthOidc::Http.singleton_class.prepend(Transport)

  class << self
    attr_accessor :current
  end

  attr_accessor :claims, :userinfo, :metadata, :token_status, :signing_key, :algorithm, :kid
  attr_reader :published_keys, :token_requests, :requests

  def initialize
    @signing_key = OpenSSL::PKey::RSA.new(2048)
    @algorithm = 'RS256'
    @kid = 'key-1'
    @published_keys = []
    publish(@signing_key, @kid)
    @claims = {}
    @userinfo = nil
    @metadata = {
      'issuer' => ISSUER,
      'authorization_endpoint' => "#{ISSUER}/authorize",
      'token_endpoint' => "#{ISSUER}/token",
      'userinfo_endpoint' => "#{ISSUER}/userinfo",
      'jwks_uri' => "#{ISSUER}/jwks"
    }
    @token_status = 200
    @token_requests = []
    @requests = []
    @codes = {}
  end

  def publish(key, kid)
    jwk = JWT::JWK.new(key, kid: kid).export.transform_keys(&:to_s)
    @published_keys << jwk.merge('use' => 'sig')
  end

  def rotate_key!
    @signing_key = OpenSSL::PKey::RSA.new(2048)
    @kid = 'key-2'
    @published_keys.clear
    publish(@signing_key, @kid)
  end

  # What the authorization endpoint would do: returns a code
  def authorize(authorization_params)
    code = SecureRandom.hex(16)
    @codes[code] = authorization_params
    code
  end

  def default_claims(nonce)
    now = Time.now.to_i
    {'iss' => ISSUER, 'aud' => CLIENT_ID, 'sub' => 'sub-1', 'nonce' => nonce,
     'iat' => now, 'exp' => now + 300}
  end

  def sign(payload, key: signing_key, alg: algorithm, headers: {})
    JWT.encode(payload, key, alg, {'kid' => kid}.merge(headers).compact)
  end

  def handle(uri, request)
    @requests << uri.path
    case uri.path
    when '/realm/.well-known/openid-configuration' then [200, metadata.to_json]
    when '/realm/jwks' then [200, {'keys' => published_keys}.to_json]
    when '/realm/token' then token_response(request)
    when '/realm/userinfo'
      userinfo ? [200, userinfo.to_json] : [401, {'error' => 'invalid_token'}.to_json]
    else [404, '{}']
    end
  end

  private

  def token_response(request)
    form = URI.decode_www_form(request.body).to_h
    @token_requests << {form: form, authorization: request['Authorization']}
    return [token_status, {'error' => 'invalid_grant'}.to_json] unless token_status == 200

    authorization = @codes.delete(form['code'])
    challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(form['code_verifier'].to_s), padding: false)
    unless authorization && authorization['code_challenge'] == challenge &&
           authorization['redirect_uri'] == form['redirect_uri']
      return [400, {'error' => 'invalid_grant'}.to_json]
    end

    id_token = sign(default_claims(authorization['nonce']).merge(claims).compact)
    [200, {'access_token' => 'at-secret-value', 'token_type' => 'Bearer', 'id_token' => id_token}.to_json]
  end
end

module RedmineAuthOidcTestHelper
  def setup_oidc
    RedmineAuthOidc::Provider.clear_cache
    @idp = FakeProvider.current = FakeProvider.new
    Setting.plugin_redmine_auth_oidc = RedmineAuthOidc::Settings::DEFAULTS.merge(
      'enabled' => '1',
      'issuer' => FakeProvider::ISSUER,
      'client_id' => FakeProvider::CLIENT_ID,
      'client_secret_password' => FakeProvider::CLIENT_SECRET,
      'allow_self_link' => '1',
      'auto_create' => '0'
    )
  end

  def teardown_oidc
    FakeProvider.current = nil
    RedmineAuthOidc::Provider.clear_cache
  end

  def configure_oidc(settings)
    Setting.plugin_redmine_auth_oidc = Setting.plugin_redmine_auth_oidc.to_h.merge(settings.stringify_keys)
  end

  def link_identity(user, sub = 'sub-1', via = 'self')
    RedmineAuthOidcIdentity.create!(
      user: user, issuer: FakeProvider::ISSUER, subject: sub, linked_via: via,
      identity_digest: RedmineAuthOidcIdentity.digest_for(FakeProvider::ISSUER, sub)
    )
  end
end
