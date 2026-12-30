# frozen_string_literal: true

require File.expand_path('../test_helper', File.dirname(File.expand_path(__FILE__)))

class RedmineAuthOidcLogoutTest < Redmine::IntegrationTest
  include RedmineAuthOidcTestHelper

  END_SESSION = "#{FakeProvider::ISSUER}/logout"

  def setup
    setup_oidc
    link_identity(User.find_by_login('jsmith'))
    @idp.metadata['end_session_endpoint'] = END_SESSION
    configure_oidc('idp_logout' => '1')
  end

  def teardown
    teardown_oidc
  end

  def test_logout_also_logs_out_at_the_provider
    assert_difference 'RedmineAuthOidcSession.count', 1 do
      oidc_login
    end
    assert_difference 'RedmineAuthOidcSession.count', -1 do
      post '/logout'
    end
    assert_response :redirect
    assert response.location.start_with?("#{END_SESSION}?"), response.location
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    assert_equal FakeProvider::CLIENT_ID, query['client_id']
    assert_equal 'http://localhost:3000/', query['post_logout_redirect_uri']
    assert_equal 3, query['id_token_hint'].split('.').size
    assert_nil session[:user_id]
  end

  def test_provider_without_logout_endpoint
    @idp.metadata.delete('end_session_endpoint')
    oidc_login
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
    assert_nil session[:user_id]
  end

  def test_off_by_default
    configure_oidc('idp_logout' => RedmineAuthOidc::Settings::DEFAULTS['idp_logout'])
    assert_no_difference 'RedmineAuthOidcSession.count' do
      oidc_login
    end
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
  end

  def test_password_login_logs_out_of_redmine_only
    log_user('jsmith', 'jsmith')
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
  end

  def test_unreadable_id_token_does_not_stop_the_logout
    oidc_login
    RedmineAuthOidcSession.any_instance.stubs(:hint).raises(OpenSSL::Cipher::CipherError)
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
    assert_nil session[:user_id]
  end

  def test_turning_the_setting_off_removes_the_tokens
    oidc_login
    reset!
    log_user('admin', 'admin')
    post '/settings/plugin/redmine_auth_oidc', params: {settings: {issuer: FakeProvider::ISSUER, idp_logout: '0'}}
    assert_equal 0, RedmineAuthOidcSession.count
  end

  private

  def oidc_login
    post '/oidc/login'
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    get '/oidc/callback', params: {code: @idp.authorize(query), state: query['state']}
    assert_equal User.find_by_login('jsmith').id, session[:user_id]
  end
end
