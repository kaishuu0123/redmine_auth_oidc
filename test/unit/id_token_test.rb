# frozen_string_literal: true

require File.expand_path('../test_helper', File.dirname(File.expand_path(__FILE__)))

class RedmineAuthOidcIdTokenTest < ActiveSupport::TestCase
  include RedmineAuthOidcTestHelper

  def setup
    setup_oidc
    @provider = RedmineAuthOidc::Provider.for(FakeProvider::ISSUER)
    @claims = @idp.default_claims('the-nonce')
  end

  def teardown
    teardown_oidc
  end

  def test_valid_token
    assert_equal 'sub-1', verify(@idp.sign(@claims))['sub']
  end

  def test_other_asymmetric_algorithms
    # published before the first use: the keys are cached afterwards
    ec = OpenSSL::PKey::EC.generate('prime256v1')
    @idp.publish(ec, 'ec-1')
    assert_equal 'sub-1', verify(@idp.sign(@claims, alg: 'PS256'))['sub']
    token = @idp.sign(@claims, key: ec, alg: 'ES256', headers: {'kid' => 'ec-1'})
    assert_equal 'sub-1', verify(token)['sub']
  end

  def test_token_without_kid
    assert_equal 'sub-1', verify(@idp.sign(@claims, headers: {'kid' => nil}))['sub']
  end

  def test_multiple_audiences_with_authorized_party
    assert verify(@idp.sign(@claims.merge('aud' => ['redmine', 'api'], 'azp' => 'redmine')))
  end

  def test_google_issuer_without_scheme_only_for_google
    google = stub(issuer: 'https://accounts.google.com', jwks: @idp.published_keys)
    token = @idp.sign(@claims.merge('iss' => 'accounts.google.com'))
    claims = RedmineAuthOidc::IdToken.new(google, client_id: 'redmine', nonce: 'the-nonce').verify(token)
    assert_equal 'https://accounts.google.com', claims['iss']
    assert_invalid token, 'issuer'
  end

  def test_alg_none
    assert_invalid JWT.encode(@claims, nil, 'none'), 'not allowed'
    header = Base64.urlsafe_encode64('{"alg":"None"}', padding: false)
    assert_invalid "#{header}.#{JWT.encode(@claims, nil, 'none').split('.')[1]}.", 'not allowed'
  end

  def test_hmac_is_not_accepted
    assert_invalid JWT.encode(@claims, FakeProvider::CLIENT_SECRET * 3, 'HS256'), 'not allowed'
    # the classic key confusion: the public key used as HMAC secret
    forged = raw_token({'alg' => 'HS256', 'kid' => 'key-1'}, @claims) do |input|
      OpenSSL::HMAC.digest('SHA256', @idp.signing_key.public_to_pem, input)
    end
    assert_invalid forged, 'not allowed'
  end

  def test_signature_of_another_key
    assert_invalid @idp.sign(@claims, key: OpenSSL::PKey::RSA.new(2048)), 'signature'
  end

  def test_altered_payload
    head, _, signature = @idp.sign(@claims).split('.')
    payload = Base64.urlsafe_encode64(@claims.merge('sub' => 'other').to_json, padding: false)
    assert_invalid [head, payload, signature].join('.'), 'signature'
  end

  def test_unknown_kid
    assert_invalid @idp.sign(@claims, headers: {'kid' => 'nope'}), 'signature'
  end

  def test_encryption_key_is_not_used_for_signatures
    @idp.published_keys.first['use'] = 'enc'
    assert_invalid @idp.sign(@claims), 'signature'
  end

  def test_garbage
    ['', 'abc', 'a.b', 'a.b.c', 'a.b.c.d.e'].each do |token|
      assert_raises(RedmineAuthOidc::Error, token.inspect) {verify(token)}
    end
  end

  def test_critical_header
    assert_invalid @idp.sign(@claims, headers: {'crit' => ['exp']}), 'critical'
  end

  def test_claims
    now = Time.now.to_i
    [
      [{'iss' => 'https://evil.example.test'}, 'issuer'],
      [{'iss' => "#{FakeProvider::ISSUER}/"}, 'issuer'],
      [{'aud' => 'other'}, 'audience'],
      [{'aud' => nil}, 'audience'],
      [{'aud' => ['redmine', 'api']}, 'authorized party'],
      [{'azp' => 'other'}, 'authorized party'],
      [{'exp' => now - 120}, 'exp'],
      [{'exp' => nil}, 'exp'],
      [{'exp' => (now + 300).to_s}, 'exp'],
      [{'iat' => now + 600}, 'iat'],
      [{'iat' => nil}, 'iat'],
      [{'nbf' => now + 600}, 'not yet valid'],
      [{'nonce' => 'other'}, 'nonce'],
      [{'nonce' => nil}, 'nonce'],
      [{'sub' => nil}, 'sub'],
      [{'sub' => ''}, 'sub'],
      [{'sub' => 'x' * 256}, 'sub']
    ].each do |change, reason|
      # signed by hand: the jwt gem refuses to encode some of these values
      token = raw_token({'alg' => 'RS256', 'kid' => 'key-1'}, @claims.merge(change).compact) do |input|
        @idp.signing_key.sign('SHA256', input)
      end
      assert_invalid token, reason
    end
  end

  def test_key_rotation
    assert verify(@idp.sign(@claims))
    @idp.rotate_key!
    with_refresh_interval(0) do
      assert verify(@idp.sign(@claims))
    end
    assert_equal 2, @idp.requests.count('/realm/jwks')
  end

  def test_forced_reloads_are_limited
    3.times do
      assert_invalid @idp.sign(@claims, headers: {'kid' => 'nope'}), 'signature'
    end
    assert_equal 1, @idp.requests.count('/realm/jwks')
  end

  # Discovery and transport

  def test_discovery_requires_https_endpoints
    RedmineAuthOidc::Provider.clear_cache
    @idp.metadata = @idp.metadata.merge('token_endpoint' => 'http://idp.example.test/token')
    assert_raises(RedmineAuthOidc::Error) {RedmineAuthOidc::Provider.for(FakeProvider::ISSUER).metadata}
  end

  def test_secure_urls
    assert RedmineAuthOidc::Http.secure_url?('https://idp.example.test/')
    assert RedmineAuthOidc::Http.secure_url?('http://localhost:8080/realm')
    ['http://idp.example.test/', 'ftp://localhost/', 'https:///x', '/relative', '', 'http://exa mple/'].each do |url|
      assert_not RedmineAuthOidc::Http.secure_url?(url), url.inspect
    end
  end

  def test_http_transport
    FakeProvider.current = nil
    server = TCPServer.new('127.0.0.1', 0)
    thread = Thread.new do
      [['200 OK', '{"a":1}'], ['302 Found', '{}'], ['200 OK', 'secret-garbage']].each do |status, body|
        client = server.accept
        while (line = client.gets) && line != "\r\n"; end
        client.write("HTTP/1.1 #{status}\r\nLocation: http://evil/\r\nContent-Length: #{body.bytesize}\r\n" \
                     "Connection: close\r\n\r\n#{body}")
        client.close
      end
    end
    url = "http://127.0.0.1:#{server.addr[1]}/x"
    assert_equal({'a' => 1}, RedmineAuthOidc::Http.get_json(url))
    assert_match(/HTTP 302/, assert_raises(RedmineAuthOidc::Error) {RedmineAuthOidc::Http.get_json(url)}.message)
    error = assert_raises(RedmineAuthOidc::Error) {RedmineAuthOidc::Http.get_json(url)}
    assert_not_includes error.message, 'secret-garbage'
  ensure
    thread&.kill
    server&.close
  end

  private

  def raw_token(header, payload)
    input = [header, payload].map {|part| Base64.urlsafe_encode64(part.to_json, padding: false)}.join('.')
    "#{input}.#{Base64.urlsafe_encode64(yield(input), padding: false)}"
  end

  def verify(token)
    RedmineAuthOidc::IdToken.new(@provider, client_id: FakeProvider::CLIENT_ID, nonce: 'the-nonce').verify(token)
  end

  def assert_invalid(token, reason)
    error = assert_raises(RedmineAuthOidc::Error, reason) {verify(token)}
    assert_includes error.message, reason
  end

  def with_refresh_interval(seconds)
    original = RedmineAuthOidc::Provider::MIN_REFRESH_INTERVAL
    RedmineAuthOidc::Provider.send(:remove_const, :MIN_REFRESH_INTERVAL)
    RedmineAuthOidc::Provider.const_set(:MIN_REFRESH_INTERVAL, seconds)
    yield
  ensure
    RedmineAuthOidc::Provider.send(:remove_const, :MIN_REFRESH_INTERVAL)
    RedmineAuthOidc::Provider.const_set(:MIN_REFRESH_INTERVAL, original)
  end
end
