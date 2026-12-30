# frozen_string_literal: true

require File.expand_path('../test_helper', File.dirname(File.expand_path(__FILE__)))

class RedmineAuthOidcLoginTest < Redmine::IntegrationTest
  include RedmineAuthOidcTestHelper

  def setup
    setup_oidc
    @user = User.find_by_login('jsmith')
    ActionMailer::Base.deliveries.clear
  end

  def teardown
    teardown_oidc
  end

  # Login page

  def test_login_page_has_the_button_and_keeps_the_password_form
    get '/login', params: {back_url: 'http://www.example.com/issues'}
    assert_response :success
    assert_select 'form#redmine-auth-oidc-login-form[action=?][method=post]', '/oidc/login' do
      assert_select 'input[name=back_url][value=?]', '/issues'
      assert_select 'input[type=submit][value=?]', 'Log in with OpenID Connect'
    end
    assert_select '#login-form input[name=password]'
  end

  def test_disabled_plugin_hides_the_button_and_the_routes
    configure_oidc('enabled' => '0')
    get '/login'
    assert_select '#redmine-auth-oidc-login', 0
    post '/oidc/login'
    assert_response :not_found
    get '/oidc/callback', params: {code: 'x', state: 'y'}
    assert_response :not_found
  end

  def test_password_login_still_works
    log_user('jsmith', 'jsmith')
  end

  # Authorization request

  def test_start_redirects_with_state_nonce_and_pkce
    query = start_login
    assert_equal 'code', query['response_type']
    assert_equal FakeProvider::CLIENT_ID, query['client_id']
    assert_equal 'openid profile email', query['scope']
    assert_equal 'S256', query['code_challenge_method']
    assert_equal "#{Setting.protocol}://#{Setting.host_name}/oidc/callback", query['redirect_uri']
    %w(state nonce code_challenge).each {|key| assert_operator query[key].length, :>=, 43, key}
    assert_nil query['client_secret']
    assert_nil query['hd']
  end

  def test_start_requires_the_csrf_token
    ActionController::Base.allow_forgery_protection = true
    post '/oidc/login'
    assert_response :unprocessable_content
    assert_empty @idp.requests
  ensure
    ActionController::Base.allow_forgery_protection = false
  end

  def test_issuer_mismatch_in_discovery
    @idp.metadata = @idp.metadata.merge('issuer' => 'https://evil.example.test')
    post '/oidc/login'
    assert_redirected_to '/login'
    assert_equal 'Authentication with OpenID Connect failed.', flash[:error]
  end

  # Successful login

  def test_linked_user_logs_in
    link_identity(@user)
    sign_in
    assert_redirected_to '/my/page'
    assert_equal @user.id, session[:user_id]
    assert_nil session[:redmine_auth_oidc_flow]
    assert User.verify_session_token(@user.id, session[:tk])
    assert_not_nil RedmineAuthOidcIdentity.lookup(FakeProvider::ISSUER, 'sub-1').last_login_at
    # no UserInfo request is needed for a linked account
    assert_not_includes @idp.requests, '/realm/userinfo'
    token_request = @idp.token_requests.sole
    expected = ['redmine:s3cret%3A%2F%2B+value'].pack('m0')
    assert_equal "Basic #{expected}", token_request[:authorization]
    assert_nil token_request[:form]['client_secret']
  end

  def test_client_secret_post_when_basic_is_not_supported
    @idp.metadata = @idp.metadata.merge('token_endpoint_auth_methods_supported' => ['client_secret_post'])
    link_identity(@user)
    sign_in
    assert_equal FakeProvider::CLIENT_SECRET, @idp.token_requests.sole[:form]['client_secret']
  end

  def test_public_client
    configure_oidc('client_secret_password' => '')
    link_identity(@user)
    sign_in
    assert_equal @user.id, session[:user_id]
    assert_nil @idp.token_requests.sole[:authorization]
    assert_equal FakeProvider::CLIENT_ID, @idp.token_requests.sole[:form]['client_id']
  end

  def test_back_url_is_followed
    link_identity(@user)
    sign_in(back_url: 'http://www.example.com/issues')
    assert_redirected_to '/issues'
  end

  def test_foreign_back_url_is_ignored
    link_identity(@user)
    sign_in(back_url: 'https://evil.example.test/')
    assert_redirected_to '/my/page'
  end

  def test_back_url_and_autologin_of_the_callback_are_ignored
    link_identity(@user)
    with_settings autologin: '7' do
      sign_in(callback_params: {back_url: '/projects', autologin: '1'})
    end
    assert_redirected_to '/my/page'
    assert_equal 0, Token.where(action: 'autologin', user_id: @user.id).count
  end

  def test_session_is_reset
    link_identity(@user)
    query = start_login
    session_id = session.id.to_s
    finish(query)
    assert_not_equal session_id, session.id.to_s
  end

  # Flow protection

  def test_wrong_state
    link_identity(@user)
    query = start_login
    finish(query, state: 'forged')
    assert_failure(:error_oidc_state)
    assert_empty @idp.token_requests
    # the pending request of the user is not destroyed by a forged callback
    finish(query)
    assert_equal @user.id, session[:user_id]
  end

  def test_callback_without_a_request_of_this_session
    link_identity(@user)
    get '/oidc/callback', params: {code: 'abc', state: 'abc'}
    assert_failure(:error_oidc_state)
  end

  def test_state_is_usable_only_once
    link_identity(@user)
    query = start_login
    @idp.token_status = 400
    finish(query)
    assert_failure
    @idp.token_status = 200
    finish(query)
    assert_failure(:error_oidc_state)
  end

  def test_expired_flow
    link_identity(@user)
    query = start_login
    travel 11.minutes
    finish(query)
    assert_failure(:error_oidc_state)
  end

  def test_code_of_another_authorization_request_fails_pkce
    link_identity(@user)
    victim = start_login
    stolen_code = @idp.authorize(victim)
    attacker = start_login
    get '/oidc/callback', params: {code: stolen_code, state: attacker['state']}
    assert_failure
  end

  def test_error_from_the_provider
    query = start_login
    get '/oidc/callback', params: {error: 'access_denied', state: query['state']}
    assert_failure
    assert_empty @idp.token_requests
  end

  def test_iss_parameter_of_another_issuer
    link_identity(@user)
    finish(start_login, iss: 'https://evil.example.test')
    assert_failure
    assert_empty @idp.token_requests
  end

  def test_iss_parameter_is_required_when_announced
    @idp.metadata = @idp.metadata.merge('authorization_response_iss_parameter_supported' => true)
    link_identity(@user)
    finish(start_login)
    assert_failure
    finish(start_login, iss: FakeProvider::ISSUER)
    assert_equal @user.id, session[:user_id]
  end

  def test_invalid_id_token
    link_identity(@user)
    @idp.claims = {'aud' => 'somebody-else'}
    sign_in
    assert_failure
  end

  def test_secrets_are_not_logged
    link_identity(@user)
    log = StringIO.new
    logger = ActiveSupport::Logger.new(log)
    Rails.logger.broadcast_to(logger)
    query = start_login
    code = @idp.authorize(query)
    get '/oidc/callback', params: {code: code, state: query['state']}
    assert_equal '[FILTERED]', request.filtered_parameters['code']
    assert_not_includes request.filtered_path, code
    post '/logout'
    @idp.token_status = 401
    sign_in
    assert_includes log.string, 'redmine_auth_oidc'
    [code, 's3cret', 'at-secret-value', 'eyJ'].each do |secret|
      assert_not_includes log.string, secret
    end
  ensure
    Rails.logger.stop_broadcasting_to(logger) if logger
  end

  # Account states

  def test_unknown_identity
    sign_in
    assert_failure(:error_oidc_no_account)
  end

  def test_locked_user
    link_identity(@user)
    @user.lock!
    sign_in
    assert_redirected_to '/login'
    assert_nil session[:user_id]
    assert_equal I18n.t(:notice_account_locked), flash[:error]
  end

  def test_registered_user
    link_identity(@user)
    @user.register!
    sign_in
    assert_nil session[:user_id]
    assert_not_nil flash[:error]
  end

  def test_two_factor_authentication_is_required
    @user.update!(twofa_scheme: 'totp', twofa_totp_key: ROTP::Base32.random_base32)
    link_identity(@user)
    with_settings twofa: '1' do
      sign_in(back_url: 'http://www.example.com/issues')
      assert_redirected_to '/account/twofa/confirm'
      assert_nil session[:user_id]
      follow_redirect!
      assert_response :success
      post '/account/twofa', params: {twofa_code: ROTP::TOTP.new(@user.reload.twofa_totp_key).now}
      assert_redirected_to '/issues'
      assert_equal @user.id, session[:user_id]
    end
  end

  def test_mandatory_two_factor_activation
    link_identity(@user)
    with_settings twofa: '2' do
      sign_in
      assert_equal @user.id, session[:user_id]
      assert_equal '1', session[:must_activate_twofa]
    end
  end

  def test_login_required_does_not_block_the_flow
    link_identity(@user)
    with_settings login_required: '1' do
      sign_in
      assert_equal @user.id, session[:user_id]
    end
  end

  # Linking by email address

  def test_email_linking_is_off_by_default
    profile('email' => @user.mail, 'email_verified' => true)
    sign_in
    assert_failure(:error_oidc_no_account)
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_email_linking
    configure_oidc('link_by_email' => '1')
    profile('email' => @user.mail.upcase, 'email_verified' => true)
    sign_in
    assert_equal @user.id, session[:user_id]
    assert_equal 'email', @user.redmine_auth_oidc_identities.sole.linked_via
    assert_equal [@user.mail], ActionMailer::Base.deliveries.last.to
  end

  def test_email_linking_requires_a_verified_email
    configure_oidc('link_by_email' => '1')
    [nil, false, 'false', 1].each do |verified|
      profile({'email' => @user.mail, 'email_verified' => verified}.compact)
      sign_in
      assert_failure(:error_oidc_cannot_link)
    end
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_email_linking_never_links_administrators
    configure_oidc('link_by_email' => '1')
    profile('email' => User.find(1).mail, 'email_verified' => true)
    sign_in
    assert_failure(:error_oidc_cannot_link)
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_email_linking_skips_inactive_users
    configure_oidc('link_by_email' => '1')
    profile('email' => @user.mail, 'email_verified' => true)
    [:lock!, :register!].each do |state|
      @user.public_send(state)
      sign_in
      assert_failure(:error_oidc_cannot_link)
    end
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_email_linking_ignores_additional_addresses
    configure_oidc('link_by_email' => '1')
    EmailAddress.create!(user: @user, address: 'other@somenet.foo')
    profile('email' => 'other@somenet.foo', 'email_verified' => true)
    sign_in
    assert_failure(:error_oidc_cannot_link)
  end

  def test_email_linking_does_not_replace_an_identity
    configure_oidc('link_by_email' => '1')
    link_identity(@user, 'previous-subject')
    profile('email' => @user.mail, 'email_verified' => true)
    sign_in
    assert_failure(:error_oidc_cannot_link)
  end

  def test_email_from_userinfo
    configure_oidc('link_by_email' => '1')
    @idp.userinfo = {'sub' => 'sub-1', 'email' => @user.mail, 'email_verified' => true}
    sign_in
    assert_equal @user.id, session[:user_id]
  end

  def test_userinfo_of_another_subject_is_rejected
    configure_oidc('link_by_email' => '1')
    @idp.userinfo = {'sub' => 'sub-2', 'email' => @user.mail, 'email_verified' => true}
    sign_in
    assert_failure
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  # Provider specific behaviour

  def test_other_verification_claim_is_opt_in
    configure_oidc('link_by_email' => '1')
    profile('email' => @user.mail, 'xms_edov' => true)
    sign_in
    assert_failure(:error_oidc_cannot_link)
    configure_oidc('email_verified_claim' => 'xms_edov')
    sign_in
    assert_equal @user.id, session[:user_id]
  end

  def test_hosted_domain_restriction
    configure_oidc('allowed_hosted_domains' => 'Example.com')
    link_identity(@user)
    [nil, 'other.example'].each do |hd|
      profile({'hd' => hd}.compact)
      sign_in
      assert_failure(:error_oidc_domain)
    end
    profile('hd' => 'example.com')
    assert_equal 'example.com', start_login['hd']
    sign_in
    assert_equal @user.id, session[:user_id]
  end

  def test_hosted_domain_of_userinfo_is_not_trusted
    configure_oidc('allowed_hosted_domains' => 'example.com', 'link_by_email' => '1')
    @idp.userinfo = {'sub' => 'sub-1', 'hd' => 'example.com', 'email' => @user.mail, 'email_verified' => true}
    sign_in
    assert_failure(:error_oidc_domain)
  end

  # Just-in-time provisioning

  def test_linking_by_the_user_is_suggested_only_when_it_is_allowed
    profile(new_person)
    sign_in
    assert_includes flash[:error], I18n.t(:text_oidc_link_hint)

    configure_oidc('allow_self_link' => '0')
    sign_in
    assert_equal I18n.t(:error_oidc_no_account), flash[:error]
  end

  def test_linking_by_the_user_is_off_by_default
    assert_equal '0', RedmineAuthOidc::Settings::DEFAULTS['allow_self_link']
  end

  def test_no_account_is_created_for_just_any_google_account
    with_settings plugin_redmine_auth_oidc: RedmineAuthOidc::Settings::DEFAULTS.merge('issuer' => 'https://accounts.google.com') do
      assert RedmineAuthOidc::Settings.open_to_any_google_account?
    end
    with_settings plugin_redmine_auth_oidc: RedmineAuthOidc::Settings::DEFAULTS.merge('issuer' => 'https://accounts.google.com', 'allowed_hosted_domains' => 'example.com') do
      assert_not RedmineAuthOidc::Settings.open_to_any_google_account?
    end

    configure_oidc('auto_create' => '1')
    RedmineAuthOidc::Settings.stubs(:open_to_any_google_account?).returns(true)
    profile(new_person)
    assert_no_difference('User.count') {sign_in}
    assert flash[:error].start_with?(I18n.t(:error_oidc_no_account))
  end

  def test_auto_creation_is_on_by_default
    assert_equal '1', RedmineAuthOidc::Settings::DEFAULTS['auto_create']
  end

  def test_no_account_is_created_when_creation_is_off
    with_settings self_registration: '3' do
      profile(new_person)
      assert_no_difference('User.count') {sign_in}
      assert_failure(:error_oidc_no_account)
    end
  end

  def test_auto_creation_while_self_registration_is_disabled
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '0' do
      profile(new_person)
      assert_difference(['User.count', 'RedmineAuthOidcIdentity.count']) {sign_in}
      assert User.find_by_login('taro').active?
    end
  end

  def test_auto_creation_with_automatic_activation
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '3' do
      profile(new_person)
      assert_difference(['User.count', 'RedmineAuthOidcIdentity.count']) {sign_in}
      user = User.find_by_login('taro')
      assert_equal user.id, session[:user_id]
      assert_equal %w(Taro Yamada taro@example.net), [user.firstname, user.lastname, user.mail]
      assert user.active?
      assert_not user.admin?
      assert_redirected_to '/my/page'
    end
  end

  def test_auto_creation_with_manual_activation
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '2' do
      profile(new_person)
      assert_difference('User.count') {sign_in}
      assert_nil session[:user_id]
      assert User.find_by_login('taro').registered?
      assert_equal I18n.t(:notice_account_pending), flash[:error]
    end
  end

  def test_auto_creation_with_email_activation
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '1' do
      profile(new_person.merge('email_verified' => false))
      assert_difference(['User.count', "Token.where(action: 'register').count"]) {sign_in}
      assert_nil session[:user_id]
      assert User.find_by_login('taro').registered?
    end
  end

  def test_auto_creation_does_not_duplicate_an_account
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '3' do
      profile(new_person.merge('email' => @user.mail))
      assert_no_difference(['User.count', 'RedmineAuthOidcIdentity.count']) {sign_in}
      assert_failure(:error_oidc_account_exists)
    end
  end

  def test_auto_creation_does_not_take_a_used_login
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '3' do
      profile(new_person.merge('preferred_username' => 'admin'))
      sign_in
      # falls back to the email address
      assert_equal 'taro@example.net', User.find(session[:user_id]).login
    end
  end

  def test_auto_creation_respects_allowed_domains
    configure_oidc('auto_create' => '1')
    with_settings self_registration: '3', email_domains_allowed: 'somenet.foo' do
      profile(new_person)
      assert_no_difference('User.count') {sign_in}
      assert_failure(:error_oidc_cannot_create)
    end
  end

  private

  def new_person
    {'preferred_username' => 'taro', 'email' => 'taro@example.net', 'email_verified' => true,
     'given_name' => 'Taro', 'family_name' => 'Yamada'}
  end

  def profile(claims)
    @idp.claims = claims
  end

  def start_login(params = {})
    post '/oidc/login', params: params
    assert_response :found
    assert response.location.start_with?("#{FakeProvider::ISSUER}/authorize?"), response.location
    URI.decode_www_form(URI.parse(response.location).query).to_h
  end

  def finish(query, params = {})
    get '/oidc/callback', params: {code: @idp.authorize(query), state: query['state']}.merge(params)
  end

  def sign_in(back_url: nil, callback_params: {})
    finish(start_login({back_url: back_url}.compact), callback_params)
  end

  def assert_failure(key = :error_oidc_failed)
    assert_redirected_to '/login'
    assert_nil session[:user_id]
    assert flash[:error].to_s.start_with?(I18n.t(key)), flash[:error]
  end
end
