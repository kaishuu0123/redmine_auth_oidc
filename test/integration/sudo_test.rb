# frozen_string_literal: true

require File.expand_path('../test_helper', File.dirname(File.expand_path(__FILE__)))

class RedmineAuthOidcSudoTest < Redmine::IntegrationTest
  include RedmineAuthOidcTestHelper

  def setup
    # Redmine's test helper turns sudo mode off
    Redmine::SudoMode.stubs(:enabled?).returns(true)
    setup_oidc
    @user = User.find_by_login('jsmith')
    link_identity(@user)
  end

  def teardown
    teardown_oidc
  end

  def test_sudo_form_offers_the_provider_and_keeps_the_password
    oidc_login
    expire_sudo_mode!
    get '/my/api_key'
    assert_response :success
    assert_select '#redmine-auth-oidc-sudo form[action=?][method=post]', '/oidc/sudo' do
      assert_select 'input[name=back_url][value=?]', '/my/api_key'
    end
    assert_select '#sudo-form input[name=sudo_password]'
  end

  def test_password_session_gets_the_form_of_redmine
    log_user('jsmith', 'jsmith')
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#sudo-form'
    assert_select '#redmine-auth-oidc-sudo', 0
  end

  def test_reauthentication_activates_sudo_mode
    oidc_login
    expire_sudo_mode!
    query = start_sudo
    assert_equal 'login', query['prompt']
    assert_equal '0', query['max_age']

    callback(query, 'auth_time' => Time.now.to_i)
    assert_redirected_to '/my/api_key'
    get '/my/api_key'
    assert_select '#sudo-form', 0
  end

  def test_login_does_not_ask_the_provider_to_authenticate_again
    query = start_login
    assert_nil query['prompt']
    assert_nil query['max_age']
  end

  def test_reauthentication_without_a_new_login_is_refused
    oidc_login
    [nil, Time.now.to_i - 3600].each do |auth_time|
      expire_sudo_mode!
      callback(start_sudo, 'auth_time' => auth_time)
      assert_equal 'The re-authentication failed.', flash[:error]
      get '/my/api_key'
      assert_select '#sudo-form'
    end
  end

  def test_reauthentication_as_someone_else_is_refused
    link_identity(User.find_by_login('dlopper'), 'sub-2')
    oidc_login
    expire_sudo_mode!
    callback(start_sudo, 'auth_time' => Time.now.to_i, 'sub' => 'sub-2')
    assert_equal 'The re-authentication failed.', flash[:error]
    assert_equal @user.id, session[:user_id]
    get '/my/api_key'
    assert_select '#sudo-form'
  end

  def test_two_factor_login_still_counts_as_a_login_at_the_provider
    @user.update!(twofa_scheme: 'totp', twofa_totp_key: 'x' * 32)
    Redmine::Twofa::Totp.any_instance.stubs(:verify!).returns(true)
    oidc_login
    post '/account/twofa', params: {twofa_code: '123456'}
    assert_equal @user.id, session[:user_id]
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#redmine-auth-oidc-sudo'
  end

  def test_skip_option_only_affects_sessions_of_the_provider
    configure_oidc('sudo_skip' => '1')
    oidc_login
    expire_sudo_mode!
    get '/my/api_key'
    assert_response :success
    assert_select '#sudo-form', 0

    post '/logout'
    log_user('jsmith', 'jsmith')
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#sudo-form'
  end

  def test_sudo_requires_a_session_of_the_provider
    log_user('jsmith', 'jsmith')
    post '/oidc/sudo'
    assert_redirected_to '/login'
  end

  def test_login_without_new_authentication_does_not_turn_sudo_mode_on
    callback(start_login, {'auth_time' => 2.hours.ago.to_i})
    get '/my/api_key'
    assert_select '#redmine-auth-oidc-sudo'
  end

  def test_login_with_new_authentication_turns_sudo_mode_on
    callback(start_login, {'auth_time' => Time.now.to_i})
    get '/my/api_key'
    assert_select '#sudo-form', 0
  end

  private

  def expire_sudo_mode!

    travel_to 20.minutes.from_now
  end

  def start_login
    post '/oidc/login'
    authorization_query
  end

  def oidc_login
    callback(start_login, {})
  end

  def start_sudo
    post '/oidc/sudo', params: {back_url: '/my/api_key'}
    authorization_query
  end

  def authorization_query
    assert_response :redirect
    Rack::Utils.parse_query(URI.parse(response.location).query)
  end

  def callback(query, claims)
    @idp.claims = claims
    get '/oidc/callback', params: {code: @idp.authorize(query), state: query['state']}
  end
end
